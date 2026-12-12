/* SPDX-License-Identifier: MIT */
#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#endif

#include "net-socket.h"
#include "peer-header.h"
#include "tls-cert-policy.h"
#include "tls-relay.h"
#include "transport-identity.h"
#include "transport-tcp.h"
#include "transport-wss.h"
#include "wss-http.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <windows.h>
#include <process.h>
#include <ws2tcpip.h>
#include <io.h>
#else
#include <netdb.h>
#include <pthread.h>
#include <stdatomic.h>
#include <unistd.h>
#endif

#include <openssl/ssl.h>
#include <openssl/err.h>

enum { BP_WSS_HANDSHAKE_MS = 5000, BP_WSS_HEADER_MS = 5000,
       BP_WSS_BRIDGE_MS = 5000, BP_WSS_MAX_CONNECTIONS = 32 };

static const char forbidden_body[] =
    "<!doctype html><html lang=\"en\"><meta charset=\"utf-8\"><meta name=\"color-scheme\" content=\"light dark\">"
    "<title>403 Forbidden</title><style>html{color-scheme:light dark}body{text-align:center}"
    "@media(prefers-color-scheme:dark){html{background:#17191c;color:#f2f2f2}}</style>"
    "<h1>BlockPost</h1><hr><h2>403 Forbidden</h2></html>";

#ifdef _WIN32
static volatile LONG active_connections;
#else
static atomic_uint active_connections;
#endif

static int reserve_connection(void)
{
#ifdef _WIN32
    if (InterlockedIncrement(&active_connections) <= BP_WSS_MAX_CONNECTIONS)
#else
    if (atomic_fetch_add_explicit(&active_connections, 1U, memory_order_relaxed)
        < BP_WSS_MAX_CONNECTIONS)
#endif
        return 1;
#ifdef _WIN32
    (void)InterlockedDecrement(&active_connections);
#else
    (void)atomic_fetch_sub_explicit(&active_connections, 1U, memory_order_relaxed);
#endif
    return 0;
}

static void release_connection(void)
{
#ifdef _WIN32
    (void)InterlockedDecrement(&active_connections);
#else
    (void)atomic_fetch_sub_explicit(&active_connections, 1U, memory_order_relaxed);
#endif
}

static int peer_address_text(const struct sockaddr_storage *peer,
                             bp_socket_length length, char output[65])
{
    if (peer == NULL || (size_t)length > sizeof(*peer))
        return 0;
    const int status = getnameinfo((const struct sockaddr *)peer, length,
                                   output, 65U, NULL, 0, NI_NUMERICHOST);
    return status == 0 && output[0] != '\0' && strchr(output, '%') == NULL;
}

static int read_http_header(struct bp_tls_relay *relay, unsigned char buffer[BP_WSS_MAX_HEADER],
                            size_t *length, uint64_t deadline, int *native_error)
{
    *length = 0;
    while (*length < BP_WSS_MAX_HEADER) {
        size_t received = 0;
        const enum bp_net_result result = bp_tls_relay_read_some(relay, buffer + *length, 1U,
                                                                  &received, deadline, native_error);
        if (result != BP_NET_OK || received != 1U)
            return 0;
        ++*length;
        if (*length >= 4U && memcmp(buffer + *length - 4U, "\r\n\r\n", 4U) == 0)
            return 1;
    }
    return 0;
}

static int read_bridge_header(bp_socket bridge, unsigned char buffer[BP_WSS_MAX_HEADER],
                              size_t *length, uint64_t deadline, int *native_error)
{
    *length = 0;
    while (*length < BP_WSS_MAX_HEADER) {
        size_t received = 0;
        const enum bp_net_result result = bp_net_recv(bridge, buffer + *length, 1U,
                                                      &received, native_error);
        if (result == BP_NET_AGAIN) {
            struct bp_net_watch watch = { .socket = bridge, .interests = BP_NET_READ };
            if (bp_net_wait(&watch, 1U, deadline, native_error) != BP_NET_OK)
                return 0;
            continue;
        }
        if (result != BP_NET_OK || received != 1U)
            return 0;
        ++*length;
        if (*length >= 4U && memcmp(buffer + *length - 4U, "\r\n\r\n", 4U) == 0)
            return 1;
    }
    return 0;
}

static int send_forbidden(struct bp_tls_relay *relay, uint64_t deadline, int *native_error)
{
    char header[512];
    const int count = snprintf(header, sizeof(header),
        "HTTP/1.1 403 Forbidden\r\nContent-Type: text/html; charset=utf-8\r\n"
        "Cache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n"
        "Content-Security-Policy: default-src 'none'; frame-ancestors 'none'; base-uri 'none'; "
        "style-src 'sha256-D8bXthgdAsJv30tH/0azoOQYxKX9Ofl3S4+vlLdgu4g='\r\n"
        "Content-Length: %zu\r\nConnection: close\r\n\r\n", sizeof(forbidden_body) - 1U);
    if (count <= 0 || (size_t)count >= sizeof(header)
        || bp_tls_relay_write_all(relay, header, (size_t)count, deadline, native_error) != BP_NET_OK
        || bp_tls_relay_write_all(relay, forbidden_body, sizeof(forbidden_body) - 1U,
                                  deadline, native_error) != BP_NET_OK
        || bp_tls_relay_close_write(relay, deadline, native_error) != BP_NET_OK)
        return 0;

    /* Встречный close_notify может прийти уже после отправки нашего. Закрытие TCP
     * с непрочитанным alert может сбросить соединение до доставки всего 403. */
    unsigned char unexpected_byte;
    size_t received = 0;
    return bp_tls_relay_read_some(relay, &unexpected_byte, sizeof(unexpected_byte), &received,
                                  deadline, native_error) == BP_NET_EOF;
}

struct wss_peer {
    SSL_CTX *context;
    bp_socket incoming;
    const char *bridge_path;
    char remote_address[65];
    int require_client_certificate;
};

#ifdef _WIN32
static unsigned int __stdcall serve_wss_peer(void *argument)
#else
static void *serve_wss_peer(void *argument)
#endif
{
    struct wss_peer *peer = argument;
    struct bp_tls_stream stream;
    struct bp_tls_relay relay;
    SSL *ssl = SSL_new(peer->context);
    bp_socket bridge = BP_NET_INVALID_SOCKET;
    int attached = 0;
    int native_error = 0;

    if (ssl == NULL)
        goto finished;
    SSL_set_accept_state(ssl);
    bp_tls_stream_init(&stream, ssl, BP_TLS_WSS, peer->require_client_certificate);
    attached = bp_tls_relay_attach(&relay, &stream, peer->incoming, &native_error) == BP_NET_OK;
    if (!attached || bp_tls_relay_handshake(&relay,
            bp_net_deadline_after(BP_WSS_HANDSHAKE_MS), &native_error) != BP_NET_OK)
        goto finished;

    unsigned char request[BP_WSS_MAX_HEADER];
    unsigned char rewritten[BP_WSS_MAX_HEADER];
    unsigned char response[BP_WSS_MAX_HEADER];
    size_t request_length = 0, rewritten_length = 0, response_length = 0;
    if (!read_http_header(&relay, request, &request_length,
                          bp_net_deadline_after(BP_WSS_HEADER_MS), &native_error))
        goto finished;
    if (!bp_wss_rewrite_request(request, request_length, peer->remote_address,
                                rewritten, sizeof(rewritten), &rewritten_length)) {
        (void)send_forbidden(&relay, bp_net_deadline_after(BP_WSS_HEADER_MS), &native_error);
        goto finished;
    }

    if (bp_net_connect_unix(peer->bridge_path,
            bp_net_deadline_after(BP_WSS_BRIDGE_MS), &bridge, &native_error) != BP_NET_OK
        || bp_net_send_full(bridge, rewritten, rewritten_length,
            bp_net_deadline_after(BP_WSS_BRIDGE_MS), &native_error) != BP_NET_OK
        || !read_bridge_header(bridge, response, &response_length,
            bp_net_deadline_after(BP_WSS_HEADER_MS), &native_error))
        goto finished;
    if (!bp_wss_validate_response(response, response_length)) {
        (void)send_forbidden(&relay, bp_net_deadline_after(BP_WSS_HEADER_MS), &native_error);
        goto finished;
    }
    if (bp_tls_relay_write_all(&relay, response, response_length,
            bp_net_deadline_after(BP_WSS_HEADER_MS), &native_error) == BP_NET_OK)
        (void)bp_tls_relay_run(&relay, bridge, &native_error);

finished:
    if (attached)
        bp_tls_relay_cleanup(&relay);
    OPENSSL_cleanse(&stream, sizeof(stream));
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

static int start_wss_peer(struct wss_peer *peer)
{
#ifdef _WIN32
    const uintptr_t thread = _beginthreadex(NULL, 0, serve_wss_peer, peer, 0, NULL);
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
        && pthread_create(&thread, &attributes, serve_wss_peer, peer) == 0;
    (void)pthread_attr_destroy(&attributes);
    return started;
#endif
}

int bp_dial_wss(const char *address, const char *name, const char *client_certificate)
{
    return bp_dial_carrier_stream(address, name, BP_TLS_WSS, client_certificate);
}

int bp_serve_wss(const char *address, const char *bridge_path, const char *certificate_file)
{
    int require_client_certificate = 0;
    SSL_CTX *context = bp_carrier_server_ctx_new(BP_TLS_WSS, &require_client_certificate);
    bp_socket listener = BP_NET_INVALID_SOCKET;
    int native_error = 0;
    int ready_reported = 0;
    int ok = 0;
#ifdef _WIN32
    const int key_fd = _fileno(stdin);
#else
    const int key_fd = STDIN_FILENO;
#endif

    if (context == NULL || !bp_net_valid_unix_path(bridge_path)
        || !bp_load_carrier_identity(context, BP_TLS_WSS, certificate_file, key_fd)
        || bp_net_listen_tcp(address, BP_WSS_MAX_CONNECTIONS, &listener, &native_error) != BP_NET_OK)
        goto finished;
    ready_reported = bp_write_transport_status(BP_TRANSPORT_READY);
    if (!ready_reported)
        goto finished;

    for (;;) {
        struct sockaddr_storage address_storage;
        bp_socket_length address_length = 0;
        bp_socket incoming = BP_NET_INVALID_SOCKET;
        const enum bp_net_result result = bp_net_accept(listener, &address_storage,
            &address_length, &incoming, &native_error);
        if (result == BP_NET_AGAIN) {
            struct bp_net_watch watch = { .socket = listener, .interests = BP_NET_READ };
            if (bp_net_wait(&watch, 1U, BP_NET_WAIT_FOREVER, &native_error) == BP_NET_OK)
                continue;
            break;
        }
        if (result != BP_NET_OK)
            break;
        if (!reserve_connection()) {
            bp_net_close(incoming);
            continue;
        }
        struct wss_peer *peer = calloc(1, sizeof(*peer));
        if (peer != NULL && peer_address_text(&address_storage, address_length, peer->remote_address)
            && SSL_CTX_up_ref(context) == 1) {
            peer->context = context;
            peer->incoming = incoming;
            peer->bridge_path = bridge_path;
            peer->require_client_certificate = require_client_certificate;
            if (start_wss_peer(peer))
                continue;
            SSL_CTX_free(context);
        }
        free(peer);
        bp_net_close(incoming);
        release_connection();
    }
finished:
    if (!ready_reported)
        (void)bp_write_transport_status(BP_TRANSPORT_REJECTED);
    if (!ok)
        fprintf(stderr, "BlockPost WSS listener stopped (TLS error %lu, socket error %d)\n",
                ERR_peek_last_error(), native_error);
    bp_net_close(listener);
    SSL_CTX_free(context);
    return ok;
}
