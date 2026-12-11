/* SPDX-License-Identifier: MIT */
#include "net-socket.h"
#include "quic-stream.h"
#include "stdio-bridge.h"
#include "tls-cert-policy.h"
#include "transport-identity.h"
#include "transport-quic.h"
#include "transport-tcp.h"

#include <limits.h>
#include <stdio.h>
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/x509v3.h>
#include <openssl/x509_vfy.h>
#ifdef _WIN32
#include <ws2tcpip.h>
#else
#include <netinet/in.h>
#endif

static int set_initial_peer(SSL *connection, bp_socket udp)
{
    struct sockaddr_storage remote = {0};
    bp_socket_length length = (bp_socket_length)sizeof(remote);
    BIO_ADDR *peer = NULL;
    BIO *bio = NULL;
    int ok = 0;

    if ((uint64_t)udp > (uint64_t)INT_MAX
        || getpeername(udp, (struct sockaddr *)&remote, &length) != 0)
        return 0;

    peer = BIO_ADDR_new();
    if (peer == NULL)
        return 0;
    if (remote.ss_family == AF_INET && (size_t)length == sizeof(struct sockaddr_in)) {
        const struct sockaddr_in *address = (const struct sockaddr_in *)&remote;
        ok = BIO_ADDR_rawmake(peer, AF_INET, &address->sin_addr, sizeof(address->sin_addr),
                             address->sin_port);
    } else if (remote.ss_family == AF_INET6 && (size_t)length == sizeof(struct sockaddr_in6)) {
        const struct sockaddr_in6 *address = (const struct sockaddr_in6 *)&remote;
        ok = BIO_ADDR_rawmake(peer, AF_INET6, &address->sin6_addr, sizeof(address->sin6_addr),
                             address->sin6_port);
    }
    if (ok != 1)
        goto failed;
    bio = BIO_new_dgram((int)udp, BIO_NOCLOSE);
    if (bio == NULL || BIO_ctrl_set_connected(bio, peer) <= 0
        || SSL_set1_initial_peer_addr(connection, peer) != 1)
        goto failed;

    /* Один BIO передаётся SSL, UDP-сокетом владеет команда. */
    SSL_set_bio(connection, bio, bio);
    BIO_ADDR_free(peer);
    return 1;

failed:
    BIO_free(bio);
    BIO_ADDR_free(peer);
    return 0;
}

static SSL *open_client_stream(SSL *connection, bp_socket udp, int *native_error)
{
    const uint64_t deadline = bp_net_deadline_after(BP_QUIC_HANDSHAKE_MS);
    for (;;) {
        ERR_clear_error();
        SSL *stream = SSL_new_stream(connection, SSL_STREAM_FLAG_NO_BLOCK);
        if (stream != NULL) {
            if (SSL_set_blocking_mode(stream, 0) == 1)
                return stream;
            SSL_free(stream);
            return NULL;
        }
        const int error = SSL_get_error(connection, 0);
        if (error != SSL_ERROR_WANT_READ && error != SSL_ERROR_WANT_WRITE)
            return NULL;
        if (bp_quic_wait(connection, udp, BP_NET_INVALID_SOCKET, 0, deadline,
                         0, native_error) != BP_NET_OK)
            return NULL;
    }
}

int bp_dial_quic(const char *address, const char *name, const char *client_certificate)
{
    bp_socket udp = BP_NET_INVALID_SOCKET;
    bp_socket local = BP_NET_INVALID_SOCKET;
    SSL_CTX *context = bp_tls_ctx_new(BP_TLS_CLIENT, BP_TLS_QUIC, 0);
    SSL *connection = NULL;
    SSL *stream = NULL;
    struct bp_stdio_bridge *pipes = NULL;
    enum bp_net_result result = BP_NET_FAILED;
    int self_signed_ip = 0;
    int native_error = 0;
    int reporting_ready = 0;
    int ok = 0;
    const char *phase = "client context";

    ASN1_OCTET_STRING *ip = a2i_IPADDRESS(name);
    const int ip_literal = ip != NULL;
    ASN1_OCTET_STRING_free(ip);
    if (context == NULL
        || SSL_CTX_set_domain_flags(context, SSL_DOMAIN_FLAG_SINGLE_THREAD) != 1
        || !bp_quic_enable_liveness(context)
        || !bp_configure_carrier_trust(context, ip_literal, &self_signed_ip)
        || !bp_load_carrier_client_identity(context, BP_TLS_QUIC, client_certificate))
        goto finished;
    phase = "connection policy";
    connection = SSL_new(context);
    if (connection == NULL)
        goto finished;
    if (!bp_tls_cert_set_peer_name(connection, name, self_signed_ip)
        || SSL_set_default_stream_mode(connection, SSL_DEFAULT_STREAM_MODE_NONE) != 1
        || SSL_set_incoming_stream_policy(connection, SSL_INCOMING_STREAM_POLICY_REJECT, 0) != 1
        || SSL_set_feature_request_uint(connection, SSL_VALUE_QUIC_IDLE_TIMEOUT, BP_QUIC_IDLE_MS) != 1)
        goto finished;

    phase = "UDP connect";
    const uint64_t deadline = bp_net_deadline_after(BP_QUIC_HANDSHAKE_MS);
    result = bp_net_dial_udp(address, deadline, &udp, &native_error);
    if (result != BP_NET_OK)
        goto finished;
    result = BP_NET_FAILED;
    phase = "network BIO";
    if (!set_initial_peer(connection, udp) || SSL_set_blocking_mode(connection, 0) != 1)
        goto finished;
    phase = "handshake";
    result = bp_quic_handshake(connection, udp, deadline, 0, &native_error);
    if (result != BP_NET_OK)
        goto finished;

    /* После аутентификации невозможность открыть поток означает отказ протокола. */
    result = BP_NET_FAILED;
    phase = "bidirectional stream";
    stream = open_client_stream(connection, udp, &native_error);
    if (stream == NULL)
        goto finished;
    phase = "stdio bridge";
    reporting_ready = 1;
    if (!bp_write_transport_status(BP_TRANSPORT_READY)
        || !bp_stdio_bridge_start(&pipes, &local, 0))
        goto finished;
    phase = "stream relay";
    result = bp_quic_relay(connection, stream, udp, local, 0, NULL, NULL,
                          bp_stdio_bridge_close_authenticated_output, pipes, &native_error);
    if (result == BP_NET_OK)
        result = bp_quic_finish_connection(connection, udp, &native_error);
    ok = bp_stdio_bridge_finish(pipes, result == BP_NET_OK);

finished:
    if (!reporting_ready)
        (void)bp_write_transport_status(result == BP_NET_UNAVAILABLE
                                           ? BP_TRANSPORT_UNAVAILABLE : BP_TRANSPORT_REJECTED);
    if (!ok)
        fprintf(stderr, "BlockPost QUIC dial closed at %s (TLS error %lu, socket error %d)\n",
                phase, ERR_peek_last_error(), native_error);
    SSL_free(stream);
    SSL_free(connection);
    SSL_CTX_free(context);
    bp_net_close(udp);
    return ok;
}
