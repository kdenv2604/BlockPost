/* SPDX-License-Identifier: MIT */
#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#endif

#include "tls-relay.h"
#include "tls-cert-policy.h"

#include "tls-test-fixture.h"

#include <stdio.h>

#ifdef _WIN32
#include <process.h>
#include <windows.h>
#else
#include <netinet/in.h>
#include <pthread.h>
#endif

enum { TRANSFER_BYTES = 1024 * 1024, IO_TIMEOUT_MS = 10000 };
#if defined(__FreeBSD__)
/* The 4 KiB socket-buffer half-close stress case is slower on FreeBSD i386. */
enum { RELAY_TRANSFER_TIMEOUT_MS = 60000 };
#else
enum { RELAY_TRANSFER_TIMEOUT_MS = 10000 };
#endif

struct endpoint {
    bp_socket wire;
    bp_socket bridge;
    bp_socket app;
    SSL *ssl;
    struct bp_tls_stream stream;
    struct bp_tls_relay relay;
    enum bp_net_result result;
    int observed_close;
    int started;
#ifdef _WIN32
    HANDLE worker;
#else
    pthread_t worker;
#endif
};

struct application {
    bp_socket socket;
    unsigned seed;
    size_t written;
    size_t read;
    int write_closed;
    int read_closed;
};

static int local_pair(bp_socket *first, bp_socket *second)
{
    bp_socket listener = BP_NET_INVALID_SOCKET;
    struct sockaddr_in bound = {0};
    bp_socket_length bound_size = (bp_socket_length)sizeof(bound);
    char name[32];
    int ok = 0;

    if (bp_net_listen_tcp("127.0.0.1:0", 1, &listener, NULL) != BP_NET_OK
        || getsockname(listener, (struct sockaddr *)&bound, &bound_size) != 0)
        goto finished;
    const int size = snprintf(name, sizeof(name), "127.0.0.1:%u", (unsigned)ntohs(bound.sin_port));
    if (size <= 0 || (size_t)size >= sizeof(name)
        || bp_net_dial_tcp(name, bp_net_deadline_after(IO_TIMEOUT_MS), first, NULL) != BP_NET_OK)
        goto finished;
    struct sockaddr_storage peer;
    bp_socket_length peer_size = (bp_socket_length)sizeof(peer);
    struct bp_net_watch listen_watch = { listener, BP_NET_READ, 0 };
    ok = bp_net_wait(&listen_watch, 1, bp_net_deadline_after(IO_TIMEOUT_MS), NULL) == BP_NET_OK
        && bp_net_accept(listener, &peer, &peer_size, second, NULL) == BP_NET_OK;

finished:
    bp_net_close(listener);
    return ok;
}

static void init_endpoint(struct endpoint *endpoint)
{
    *endpoint = (struct endpoint) {
        .wire = BP_NET_INVALID_SOCKET,
        .bridge = BP_NET_INVALID_SOCKET,
        .app = BP_NET_INVALID_SOCKET,
        .result = BP_NET_FAILED
    };
}

static int configure_endpoint(struct endpoint *endpoint, SSL_CTX *context, int server)
{
    endpoint->ssl = SSL_new(context);
    if (endpoint->ssl == NULL)
        return 0;
    if (server) {
        SSL_set_accept_state(endpoint->ssl);
    } else {
        SSL_set_connect_state(endpoint->ssl);
        if (bp_tls_cert_set_peer_name(endpoint->ssl, "localhost", 0) != 1)
            return 0;
    }
    bp_tls_stream_init(&endpoint->stream, endpoint->ssl, BP_TLS_TCP, 0);
    return bp_tls_relay_attach(&endpoint->relay, &endpoint->stream,
                               endpoint->wire, NULL) == BP_NET_OK;
}

static int close_authenticated_output(void *context)
{
    struct endpoint *endpoint = context;
    ++endpoint->observed_close;
    return bp_net_shutdown_write(endpoint->bridge, NULL) == BP_NET_OK;
}

#ifdef _WIN32
static unsigned __stdcall run_endpoint(void *context)
#else
static void *run_endpoint(void *context)
#endif
{
    struct endpoint *endpoint = context;
    endpoint->result = bp_tls_relay_handshake(&endpoint->relay,
                                              bp_net_deadline_after(IO_TIMEOUT_MS), NULL);
    if (endpoint->result == BP_NET_OK)
        endpoint->result = bp_tls_relay_run_with_output(&endpoint->relay, endpoint->bridge,
                                                        close_authenticated_output,
                                                        endpoint, NULL);
    bp_net_close(endpoint->bridge);
    bp_net_close(endpoint->wire);
#ifdef _WIN32
    return 0;
#else
    return NULL;
#endif
}

static int start_endpoint(struct endpoint *endpoint)
{
#ifdef _WIN32
    endpoint->worker = (HANDLE)_beginthreadex(NULL, 0, run_endpoint, endpoint, 0, NULL);
    endpoint->started = endpoint->worker != NULL;
#else
    endpoint->started = pthread_create(&endpoint->worker, NULL, run_endpoint, endpoint) == 0;
#endif
    return endpoint->started;
}

static void finish_endpoint(struct endpoint *endpoint)
{
    bp_net_close(endpoint->app);
    if (!endpoint->started) {
        bp_net_close(endpoint->bridge);
        bp_net_close(endpoint->wire);
    } else {
#ifdef _WIN32
        (void)WaitForSingleObject(endpoint->worker, INFINITE);
        (void)CloseHandle(endpoint->worker);
#else
        (void)pthread_join(endpoint->worker, NULL);
#endif
    }
    bp_tls_relay_cleanup(&endpoint->relay);
    SSL_free(endpoint->ssl);
}

static unsigned char test_byte(size_t offset, unsigned seed)
{
    return (unsigned char)((offset ^ (offset >> 8) ^ (offset >> 16) ^ seed) & 255U);
}

static int exchange_write(struct application *app, int *progress)
{
    if (app->written == TRANSFER_BYTES) {
        if (bp_net_shutdown_write(app->socket, NULL) != BP_NET_OK)
            return 0;
        app->write_closed = 1;
        *progress = 1;
        return 1;
    }

    unsigned char bytes[4096];
    size_t length = TRANSFER_BYTES - app->written;
    if (length > sizeof(bytes))
        length = sizeof(bytes);
    for (size_t i = 0; i < length; ++i)
        bytes[i] = test_byte(app->written + i, app->seed);
    size_t sent = 0;
    const enum bp_net_result result = bp_net_send(app->socket, bytes, length, &sent, NULL);
    if (result == BP_NET_AGAIN)
        return 1;
    if (result != BP_NET_OK || sent == 0 || sent > length)
        return 0;
    app->written += sent;
    *progress = 1;
    return 1;
}

static int exchange_read(struct application *app, unsigned expected_seed, int *progress)
{
    unsigned char bytes[4096];
    size_t received = 0;
    const enum bp_net_result result = bp_net_recv(app->socket, bytes, sizeof(bytes), &received, NULL);
    if (result == BP_NET_AGAIN)
        return 1;
    if (result == BP_NET_EOF) {
        app->read_closed = 1;
        *progress = 1;
        return app->read == TRANSFER_BYTES;
    }
    if (result != BP_NET_OK || received == 0 || app->read + received > TRANSFER_BYTES)
        return 0;
    for (size_t i = 0; i < received; ++i) {
        if (bytes[i] != test_byte(app->read + i, expected_seed))
            return 0;
    }
    app->read += received;
    *progress = 1;
    return 1;
}

static int exchange(bp_socket client, bp_socket server, int reply_after_eof)
{
    struct application apps[2] = { { .socket = client, .seed = 42 },
                                    { .socket = server, .seed = 137 } };
    const uint64_t deadline = bp_net_deadline_after(RELAY_TRANSFER_TIMEOUT_MS);
    while (bp_net_now_ms() < deadline) {
        struct bp_net_watch watches[2];
        size_t count = 0;
        int progress = 0;
        for (size_t i = 0; i < 2; ++i) {
            struct application *app = &apps[i];
            const int can_write = !app->write_closed && (i == 0 || !reply_after_eof || app->read_closed);
            if (can_write && !exchange_write(app, &progress))
                return 0;
            if (!app->read_closed && !exchange_read(app, apps[1 - i].seed, &progress))
                return 0;
            unsigned interests = 0;
            if (!app->read_closed)
                interests |= BP_NET_READ;
            if (can_write && !app->write_closed)
                interests |= BP_NET_WRITE;
            if (interests != 0)
                watches[count++] = (struct bp_net_watch) { app->socket, interests, 0 };
        }
        if (count == 0)
            return apps[0].write_closed && apps[1].write_closed;
        if (!progress && bp_net_wait(watches, count, deadline, NULL) != BP_NET_OK)
            return 0;
    }
    return 0;
}

static int test_relay(SSL_CTX *client, SSL_CTX *server, int reply_after_eof, int truncate)
{
    struct endpoint ends[2];
    init_endpoint(&ends[0]);
    init_endpoint(&ends[1]);
    const int send_buffer = 4096;
    int transferred = 0;

    if (!local_pair(&ends[0].wire, &ends[1].wire)
        || !local_pair(&ends[0].bridge, &ends[0].app)
        || !local_pair(&ends[1].bridge, &ends[1].app)
        || setsockopt(ends[0].wire, SOL_SOCKET, SO_SNDBUF,
                      (const char *)&send_buffer, sizeof(send_buffer)) != 0
        || setsockopt(ends[1].wire, SOL_SOCKET, SO_SNDBUF,
                      (const char *)&send_buffer, sizeof(send_buffer)) != 0
        || !configure_endpoint(&ends[0], client, 0)
        || !configure_endpoint(&ends[1], server, 1)
        || !start_endpoint(&ends[1]))
        goto finished;

    if (truncate) {
        transferred = bp_tls_relay_handshake(&ends[0].relay, bp_net_deadline_after(IO_TIMEOUT_MS), NULL)
                == BP_NET_OK && bp_net_shutdown_write(ends[0].wire, NULL) == BP_NET_OK;
    } else if (start_endpoint(&ends[0])) {
        transferred = exchange(ends[0].app, ends[1].app, reply_after_eof);
    }

finished:
    bp_net_close(ends[0].app);
    bp_net_close(ends[1].app);
    ends[0].app = BP_NET_INVALID_SOCKET;
    ends[1].app = BP_NET_INVALID_SOCKET;
    finish_endpoint(&ends[0]);
    finish_endpoint(&ends[1]);
    if (truncate)
        return transferred && ends[1].result == BP_NET_FAILED && ends[1].observed_close == 0;
    return transferred && ends[0].result == BP_NET_OK && ends[1].result == BP_NET_OK
        && ends[0].observed_close == 1 && ends[1].observed_close == 1;
}

static int test_handshake_status(SSL_CTX *context, int peer_fragment)
{
    struct endpoint client;
    init_endpoint(&client);
    bp_socket peer = BP_NET_INVALID_SOCKET;
    int ok = 0;
    if (!local_pair(&client.wire, &peer) || !configure_endpoint(&client, context, 0))
        goto finished;
    if (peer_fragment) {
        /* Обычная фрагментация TCP: допустимый первый байт записи пока без остатка. */
        const unsigned char tls_handshake_record_type = SSL3_RT_HANDSHAKE;
        if (bp_net_send_full(peer, &tls_handshake_record_type, 1,
                             bp_net_deadline_after(IO_TIMEOUT_MS), NULL) != BP_NET_OK)
            goto finished;
    }
    const enum bp_net_result expected = peer_fragment ? BP_NET_FAILED : BP_NET_UNAVAILABLE;
    ok = bp_tls_relay_handshake(&client.relay, bp_net_deadline_after(150), NULL) == expected;

finished:
    finish_endpoint(&client);
    bp_net_close(peer);
    return ok;
}

static int show_check(const char *name, int ok)
{
    fprintf(ok ? stdout : stderr, "%s %s\n", ok ? "PASS" : "FAIL", name);
    return ok;
}

int main(void)
{
    struct fixture keys = {0};
    SSL_CTX *client = NULL;
    SSL_CTX *server = NULL;
    int passed = 0;

    if (bp_net_init(NULL) != BP_NET_OK)
        return 1;
    if (OPENSSL_init_ssl(OPENSSL_INIT_NO_LOAD_CONFIG, NULL) != 1 || !make_fixture(&keys))
        goto finished;
    client = bp_tls_ctx_new(BP_TLS_CLIENT, BP_TLS_TCP, 0);
    server = bp_tls_ctx_new(BP_TLS_SERVER, BP_TLS_TCP, 0);
    if (client == NULL || server == NULL
        || X509_STORE_add_cert(SSL_CTX_get_cert_store(client), keys.ca_cert) != 1
        || !load_identity(server, keys.server_cert, keys.server_key))
        goto finished;
    passed = show_check("TLS relay 1 MiB simultaneously in each direction", test_relay(client, server, 0, 0));
    passed &= show_check("TLS relay full reply after half-close", test_relay(client, server, 1, 0));
    passed &= show_check("TLS relay transport EOF without authenticated output close", test_relay(client, server, 0, 1));
    passed &= show_check("TLS relay silent peer gives unavailable", test_handshake_status(client, 0));
    passed &= show_check("TLS relay timeout after peer bytes gives failed", test_handshake_status(client, 1));

finished:
    SSL_CTX_free(server);
    SSL_CTX_free(client);
    free_fixture(&keys);
    bp_net_cleanup();
    return passed ? 0 : 1;
}
