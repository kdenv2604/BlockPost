/* SPDX-License-Identifier: MIT */
#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#endif

#include "net-socket.h"
#include "peer-header.h"
#include "stdio-bridge.h"
#include "tls-cert-policy.h"
#include "tls-relay.h"
#include "transport-identity.h"
#include "transport-tcp.h"

#include <stdio.h>
#include <stdlib.h>

#include <openssl/err.h>
#include <openssl/x509v3.h>

#ifdef _WIN32
#include <windows.h>
#include <process.h>
#include <io.h>
#else
#include <pthread.h>
#include <stdatomic.h>
#include <unistd.h>
#endif

enum {
    BP_TCP_HANDSHAKE_MS = 5000,
    BP_TCP_BRIDGE_MS = 5000,
    BP_TCP_MAX_CONNECTIONS = 32
};

#ifdef _WIN32
static volatile LONG active_connections;
#else
static atomic_uint active_connections;
#endif

int bp_write_transport_status(enum bp_transport_status status)
{
    const unsigned char value = (unsigned char)status;
    return fwrite(&value, 1, 1, stdout) == 1 && fflush(stdout) == 0;
}

int bp_dial_carrier_stream(const char *address, const char *name, enum bp_tls_layer layer,
                           const char *client_certificate)
{
    bp_socket remote = BP_NET_INVALID_SOCKET;
    bp_socket local = BP_NET_INVALID_SOCKET;
    struct bp_tls_stream stream;
    struct bp_tls_relay relay;
    struct bp_stdio_bridge *pipes = NULL;
    SSL_CTX *context = bp_tls_ctx_new(BP_TLS_CLIENT, layer, 0);
    SSL *ssl = NULL;
    int self_signed_ip = 0;
    int native_error = 0;
    int attached = 0;
    int ready_reported = 0;
    int ok = 0;
    enum bp_net_result result = BP_NET_FAILED;

    ASN1_OCTET_STRING *ip = a2i_IPADDRESS(name);
    const int ip_literal = ip != NULL;
    ASN1_OCTET_STRING_free(ip);
    if (context == NULL || !bp_configure_carrier_trust(context, ip_literal, &self_signed_ip)
        || !bp_load_carrier_client_identity(context, layer, client_certificate))
        goto finished;
    ssl = SSL_new(context);
    if (ssl == NULL || !bp_tls_cert_set_peer_name(ssl, name, self_signed_ip))
        goto finished;
    SSL_set_connect_state(ssl);
    ERR_clear_error();

    const uint64_t deadline = bp_net_deadline_after(BP_TCP_HANDSHAKE_MS);
    result = bp_net_dial_tcp(address, deadline, &remote, &native_error);
    if (result != BP_NET_OK)
        goto finished;
    result = BP_NET_FAILED;
    bp_tls_stream_init(&stream, ssl, layer, 0);
    attached = bp_tls_relay_attach(&relay, &stream, remote, &native_error) == BP_NET_OK;
    if (!attached)
        goto finished;
    result = bp_tls_relay_handshake(&relay, deadline, &native_error);
    if (result != BP_NET_OK)
        goto finished;
    ready_reported = bp_write_transport_status(BP_TRANSPORT_READY);
    if (!ready_reported || !bp_stdio_bridge_start(&pipes, &local, 0))
        goto finished;

    result = bp_tls_relay_run_with_output(&relay, local,
                                         bp_stdio_bridge_close_authenticated_output,
                                         pipes, &native_error);
    ok = bp_stdio_bridge_finish(pipes, result == BP_NET_OK);

finished:
    if (!ready_reported) {
        (void)bp_write_transport_status(result == BP_NET_UNAVAILABLE
                                           ? BP_TRANSPORT_UNAVAILABLE : BP_TRANSPORT_REJECTED);
    }
    if (!ok)
        fprintf(stderr, "BlockPost %s dial closed (TLS error %lu, socket error %d)\n",
                layer == BP_TLS_WSS ? "TLS/WSS" : "TLS/TCP",
                ERR_peek_last_error(), native_error);
    if (attached)
        bp_tls_relay_cleanup(&relay);
    SSL_free(ssl);
    SSL_CTX_free(context);
    bp_net_close(remote);
    return ok;
}

int bp_dial_tcp(const char *address, const char *name, const char *client_certificate)
{
    return bp_dial_carrier_stream(address, name, BP_TLS_TCP, client_certificate);
}

struct tcp_peer {
    SSL_CTX *context;
    bp_socket incoming;
    const char *bridge;
    unsigned char header[BP_PEER_HEADER_SIZE];
    int require_client_certificate;
};

static void release_connection(void)
{
#ifdef _WIN32
    (void)InterlockedDecrement(&active_connections);
#else
    (void)atomic_fetch_sub_explicit(&active_connections, 1U, memory_order_relaxed);
#endif
}

static int reserve_connection(void)
{
    /* Только слушатель резервирует место. Рабочие потоки освобождают его. */
#ifdef _WIN32
    if (InterlockedIncrement(&active_connections) <= BP_TCP_MAX_CONNECTIONS)
#else
    if (atomic_fetch_add_explicit(&active_connections, 1U, memory_order_relaxed)
        < BP_TCP_MAX_CONNECTIONS)
#endif
        return 1;
    release_connection();
    return 0;
}

#ifdef _WIN32
static unsigned int __stdcall relay_tcp_peer(void *argument)
#else
static void *relay_tcp_peer(void *argument)
#endif
{
    struct tcp_peer *peer = argument;
    struct bp_tls_stream stream;
    struct bp_tls_relay relay;
    bp_socket bridge = BP_NET_INVALID_SOCKET;
    SSL *ssl = SSL_new(peer->context);
    int native_error = 0;
    int attached = 0;

    if (ssl == NULL)
        goto finished;
    SSL_set_accept_state(ssl);
    bp_tls_stream_init(&stream, ssl, BP_TLS_TCP, peer->require_client_certificate);
    attached = bp_tls_relay_attach(&relay, &stream, peer->incoming, &native_error) == BP_NET_OK;
    if (!attached || bp_tls_relay_handshake(&relay,
                       bp_net_deadline_after(BP_TCP_HANDSHAKE_MS), &native_error) != BP_NET_OK)
        goto finished;

    /* Ни одного обращения к служебному мосту до завершения проверенного TLS. */
    const uint64_t deadline = bp_net_deadline_after(BP_TCP_BRIDGE_MS);
    if (bp_net_connect_unix(peer->bridge, deadline, &bridge, &native_error) == BP_NET_OK
        && bp_net_send_full(bridge, peer->header, sizeof(peer->header),
                            deadline, &native_error) == BP_NET_OK) {
        (void)bp_tls_relay_run(&relay, bridge, &native_error);
    }

finished:
    if (attached)
        bp_tls_relay_cleanup(&relay);
    SSL_free(ssl);
    bp_net_close(bridge);
    bp_net_close(peer->incoming);
    SSL_CTX_free(peer->context);
    free(peer);
    release_connection();
#ifdef _WIN32
    return 0;
#else
    return NULL;
#endif
}

static int start_tcp_peer(struct tcp_peer *peer)
{
#ifdef _WIN32
    const uintptr_t thread = _beginthreadex(NULL, 0, relay_tcp_peer, peer, 0, NULL);
    if (thread == 0)
        return 0;
    (void)CloseHandle((HANDLE)thread);
    return 1;
#else
    pthread_attr_t attributes;
    pthread_t thread;
    if (pthread_attr_init(&attributes) != 0)
        return 0;
    const int started = pthread_attr_setdetachstate(&attributes, PTHREAD_CREATE_DETACHED) == 0
                        && pthread_create(&thread, &attributes, relay_tcp_peer, peer) == 0;
    (void)pthread_attr_destroy(&attributes);
    return started;
#endif
}

static int accept_tcp_peers(bp_socket listener, SSL_CTX *context, const char *bridge,
                             int require_client_certificate)
{
    for (;;) {
        struct sockaddr_storage address;
        bp_socket_length length;
        bp_socket incoming = BP_NET_INVALID_SOCKET;
        int native_error = 0;
        enum bp_net_result result = bp_net_accept(listener, &address, &length,
                                                   &incoming, &native_error);
        if (result == BP_NET_AGAIN) {
            struct bp_net_watch watch = { .socket = listener, .interests = BP_NET_READ };
            if (bp_net_wait(&watch, 1U, BP_NET_WAIT_FOREVER, &native_error) != BP_NET_OK)
                return 0;
            continue;
        }
        if (result != BP_NET_OK)
            return 0;
        if (!reserve_connection()) {
            bp_net_close(incoming);
            continue;
        }
        struct tcp_peer *peer = malloc(sizeof(*peer));
        if (peer != NULL
            && bp_encode_peer_header(peer->header, (const struct sockaddr *)&address, length)
            && SSL_CTX_up_ref(context) == 1) {
            peer->context = context;
            peer->incoming = incoming;
            peer->bridge = bridge;
            peer->require_client_certificate = require_client_certificate;
            if (start_tcp_peer(peer))
                continue;
            SSL_CTX_free(context);
        }
        free(peer);
        bp_net_close(incoming);
        release_connection();
    }
}

int bp_serve_tcp(const char *address, const char *bridge, const char *certificate_file)
{
    int require_client_certificate = 0;
    SSL_CTX *context = bp_carrier_server_ctx_new(BP_TLS_TCP, &require_client_certificate);
    bp_socket listener = BP_NET_INVALID_SOCKET;
    int native_error = 0;
    int ready_reported = 0;
    int ok = 0;
#ifdef _WIN32
    const int key_fd = _fileno(stdin);
#else
    const int key_fd = STDIN_FILENO;
#endif

    if (context != NULL && bp_net_valid_unix_path(bridge)
        && bp_load_carrier_identity(context, BP_TLS_TCP, certificate_file, key_fd)
        && bp_net_listen_tcp(address, BP_TCP_MAX_CONNECTIONS, &listener, &native_error) == BP_NET_OK) {
        ready_reported = bp_write_transport_status(BP_TRANSPORT_READY);
        if (ready_reported)
            ok = accept_tcp_peers(listener, context, bridge, require_client_certificate);
    }
    if (!ready_reported)
        (void)bp_write_transport_status(BP_TRANSPORT_REJECTED);
    if (!ok)
        fprintf(stderr, "BlockPost TLS/TCP listener closed (TLS error %lu, socket error %d)\n",
                ERR_peek_last_error(), native_error);
    bp_net_close(listener);
    SSL_CTX_free(context);
    return ok;
}
