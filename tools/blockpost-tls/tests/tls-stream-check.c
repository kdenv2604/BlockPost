/* SPDX-License-Identifier: MIT */
#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#else
#define _POSIX_C_SOURCE 200809L
#include <time.h>
#endif

#include "tls-stream.h"
#include "tls-cert-policy.h"

#include <stdio.h>
#include <string.h>

static void wait_for_tcp(void)
{
#ifdef _WIN32
    Sleep(1);
#else
    const struct timespec delay = { .tv_nsec = 1000000 };
    (void)nanosleep(&delay, NULL);
#endif
}

static int pending(enum bp_stream_result result)
{
    return result == BP_STREAM_WANT_READ || result == BP_STREAM_WANT_WRITE;
}

static int tcp_pair(SSL *client, SSL *server)
{
    BIO *listener = BIO_new_accept("127.0.0.1:0");
    BIO *outgoing = NULL;
    BIO *incoming = NULL;
    int ok = 0;

    if (listener == NULL || BIO_set_nbio(listener, 1) != 1
        || BIO_do_accept(listener) != 1)
        goto finished;
    const char *port = BIO_get_accept_port(listener);
    if (port == NULL || strcmp(port, "0") == 0)
        goto finished;
    outgoing = BIO_new_connect("127.0.0.1");
    if (outgoing == NULL || BIO_set_conn_port(outgoing, port) != 1
        || BIO_do_connect(outgoing) != 1
        || BIO_do_accept(listener) != 1)
        goto finished;
    incoming = BIO_pop(listener);
    int outgoing_fd = -1;
    if (incoming == NULL || BIO_get_fd(outgoing, &outgoing_fd) < 0
        || BIO_socket_nbio(outgoing_fd, 1) != 1)
        goto finished;
    SSL_set_bio(client, outgoing, outgoing);
    SSL_set_bio(server, incoming, incoming);
    outgoing = NULL;
    incoming = NULL;
    ok = 1;

finished:
    BIO_free(incoming);
    BIO_free(outgoing);
    BIO_free_all(listener);
    return ok;
}

static int tcp_handshake(struct bp_tls_stream *client, struct bp_tls_stream *server)
{
    for (unsigned int attempt = 0; attempt < 1500U; ++attempt) {
        const enum bp_stream_result dial = bp_tls_stream_handshake(client);
        const enum bp_stream_result accept = bp_tls_stream_handshake(server);
        if (dial == BP_STREAM_OK && accept == BP_STREAM_OK)
            return 1;
        if ((dial != BP_STREAM_OK && !pending(dial))
            || (accept != BP_STREAM_OK && !pending(accept)))
            return 0;
        wait_for_tcp();
    }
    return 0;
}

static int write_message(struct bp_tls_stream *sender, const char *message)
{
    const size_t length = strlen(message);
    size_t sent;
    for (unsigned int attempt = 0; attempt < 1500U; ++attempt) {
        const enum bp_stream_result result = bp_tls_stream_write(sender, message, length, &sent);
        if (result == BP_STREAM_OK)
            return sent == length;
        if (!pending(result))
            return 0;
        wait_for_tcp();
    }
    return 0;
}

static int read_message(struct bp_tls_stream *receiver, const char *expected)
{
    const size_t length = strlen(expected);
    unsigned char received[32];
    size_t offset = 0;
    if (length > sizeof(received))
        return 0;
    for (unsigned int attempt = 0; attempt < 1500U; ++attempt) {
        size_t count;
        const enum bp_stream_result result =
            bp_tls_stream_read(receiver, received + offset, length - offset, &count);
        if (result == BP_STREAM_OK) {
            offset += count;
            if (offset == length)
                return memcmp(received, expected, length) == 0;
        } else if (!pending(result)) {
            return 0;
        } else {
            wait_for_tcp();
        }
    }
    return 0;
}

static int read_end(struct bp_tls_stream *receiver, enum bp_stream_result expected)
{
    unsigned char byte;
    size_t count;
    for (unsigned int attempt = 0; attempt < 1500U; ++attempt) {
        const enum bp_stream_result result = bp_tls_stream_read(receiver, &byte, 1, &count);
        if (!pending(result))
            return result == expected && count == 0;
        wait_for_tcp();
    }
    return 0;
}

int bp_test_tcp_stream(SSL_CTX *client_context, SSL_CTX *server_context,
                       int truncate)
{
    SSL *client = SSL_new(client_context);
    SSL *server = SSL_new(server_context);
    struct bp_tls_stream sender;
    struct bp_tls_stream receiver;
    int passed = 0;

    bp_tls_stream_init(&sender, client, BP_TLS_TCP, 0);
    bp_tls_stream_init(&receiver, server, BP_TLS_TCP, 0);
    if (client == NULL || server == NULL
        || bp_tls_cert_set_peer_name(client, "localhost", 0) != 1
        || !tcp_pair(client, server))
        goto finished;
    SSL_set_connect_state(client);
    SSL_set_accept_state(server);
    if (!tcp_handshake(&sender, &receiver)
        || !write_message(&sender, "request") || !read_message(&receiver, "request"))
        goto finished;
    if (truncate) {
        SSL_free(client);
        client = NULL;
        passed = read_end(&receiver, BP_STREAM_FAILED);
        goto finished;
    }
    passed = bp_tls_stream_close_write(&sender) == BP_STREAM_OK
             && read_end(&receiver, BP_STREAM_EOF)
             && write_message(&receiver, "reply after half-close")
             && read_message(&sender, "reply after half-close")
             && bp_tls_stream_close_write(&receiver) == BP_STREAM_OK
             && read_end(&sender, BP_STREAM_EOF);

finished:
    fprintf(passed ? stdout : stderr, "%s TLS/TCP %s (TLS errors %lu, %lu)\n",
            passed ? "PASS" : "FAIL",
            truncate ? "truncation rejection" : "delayed reply after close_notify",
            sender.error, receiver.error);
    SSL_free(client);
    SSL_free(server);
    return passed;
}
