/* SPDX-License-Identifier: MIT */
#ifndef _WIN32
#ifdef __APPLE__
#define _DARWIN_C_SOURCE
#endif
#define _POSIX_C_SOURCE 200809L
#endif

#include "net-socket.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <afunix.h>
#include <process.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/un.h>
#include <unistd.h>
#endif

static int report(const char *label, int passed)
{
    printf("%s: %s\n", label, passed ? "OK" : "FAIL");
    return passed;
}

static int local_endpoint(bp_socket socket, int family, char *endpoint, size_t size)
{
    struct sockaddr_storage address;
    bp_socket_length length = (bp_socket_length)sizeof(address);
    if (getsockname(socket, (struct sockaddr *)&address, &length) != 0) {
        return 0;
    }
    unsigned port;
    if (family == AF_INET) {
        struct sockaddr_in local;
        memcpy(&local, &address, sizeof(local));
        port = ntohs(local.sin_port);
    } else {
        struct sockaddr_in6 local;
        memcpy(&local, &address, sizeof(local));
        port = ntohs(local.sin6_port);
    }
    int written = snprintf(endpoint, size, family == AF_INET ? "127.0.0.1:%u" : "[::1]:%u", port);
    return written > 0 && (size_t)written < size;
}

static int tcp_pair(int family, int resolve_host, bp_socket *client, bp_socket *server)
{
    bp_socket listener = BP_NET_INVALID_SOCKET;
    *client = BP_NET_INVALID_SOCKET;
    *server = BP_NET_INVALID_SOCKET;
    struct sockaddr_storage peer;
    bp_socket_length length;
    char endpoint[32];
    uint64_t deadline = bp_net_deadline_after(5000);

    int passed = bp_net_listen_tcp(family == AF_INET ? "127.0.0.1:0" : "[::1]:0", 2,
                                    &listener, NULL) == BP_NET_OK &&
        bp_net_accept(listener, &peer, &length, server, NULL) == BP_NET_AGAIN &&
        local_endpoint(listener, family, endpoint, sizeof(endpoint));

    char host_endpoint[32];
    if (passed && resolve_host) {
        const char *service = strrchr(endpoint, ':');
        int written = snprintf(host_endpoint, sizeof(host_endpoint), "localhost%s", service);
        passed = written > 0 && (size_t)written < sizeof(host_endpoint);
    }
    if (passed) {
        passed = bp_net_dial_tcp(resolve_host ? host_endpoint : endpoint, deadline, client, NULL) == BP_NET_OK;
    }

    struct bp_net_watch watch = {listener, BP_NET_READ, 0};
    if (passed) {
        passed = bp_net_wait(&watch, 1, deadline, NULL) == BP_NET_OK && watch.ready == BP_NET_READ &&
            bp_net_accept(listener, &peer, &length, server, NULL) == BP_NET_OK &&
            peer.ss_family == family &&
            (size_t)length == (family == AF_INET ? sizeof(struct sockaddr_in) : sizeof(struct sockaddr_in6));
    }
    bp_net_close(listener);
    return passed;
}

static int read_expected(bp_socket socket, const char *expected, uint64_t deadline)
{
    char data[16];
    size_t read = 0;
    size_t length = strlen(expected);
    while (read < length) {
        struct bp_net_watch watch = {socket, BP_NET_READ, 0};
        size_t count;
        if (bp_net_wait(&watch, 1, deadline, NULL) != BP_NET_OK ||
            bp_net_recv(socket, data + read, length - read, &count, NULL) != BP_NET_OK) {
            return 0;
        }
        read += count;
    }
    return memcmp(data, expected, length) == 0;
}

static int refused(void)
{
    struct sockaddr_in address = {0};
    char endpoint[32];
    bp_socket bound = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    bp_socket client = BP_NET_INVALID_SOCKET;
    if (bound == BP_NET_INVALID_SOCKET) {
        return 0;
    }
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(0x7f000001u);
    int error = 0;
    int reserved = bind(bound, (struct sockaddr *)&address, sizeof(address)) == 0 &&
        local_endpoint(bound, AF_INET, endpoint, sizeof(endpoint));
    /* Проверяем порт без слушателя, а не платформенно-зависимое поведение
     * connect к ещё открытому, но не переведённому в listen сокету. */
    if (reserved) {
        bp_net_close(bound);
        bound = BP_NET_INVALID_SOCKET;
    }
    int passed = reserved &&
        bp_net_dial_tcp(endpoint, bp_net_deadline_after(5000), &client, &error) == BP_NET_UNAVAILABLE &&
        client == BP_NET_INVALID_SOCKET;
#ifdef _WIN32
    passed &= error == WSAECONNREFUSED;
#else
    passed &= error == ECONNREFUSED;
#endif
    if (!passed) {
        printf("native connect error: %d\n", error);
    }
    bp_net_close(client);
    if (bound != BP_NET_INVALID_SOCKET) {
        bp_net_close(bound);
    }
    return passed;
}

#ifndef _WIN32
static int backpressure(bp_socket sender, bp_socket receiver)
{
    size_t length = 8U * 1024U * 1024U;
    unsigned char *data = calloc(length, 1);
    if (data == NULL) {
        return 0;
    }
    data[0] = 0x7d;
    uint64_t deadline = bp_net_deadline_after(100);
    int error;
    enum bp_net_result status = bp_net_send_full(sender, data, length, deadline, &error);
    int passed = status == BP_NET_UNAVAILABLE && bp_net_now_ms() >= deadline &&
        read_expected(receiver, "}", bp_net_deadline_after(1000));
    if (!passed) {
        printf("backpressure send result %d, native error %d\n", (int)status, error);
    }
    free(data);
    return passed;
}
#endif

static int mixed_pair(const char *directory, bp_socket tcp_client, bp_socket tcp_server)
{
    struct sockaddr_un address = {0};
    bp_socket bridge = BP_NET_INVALID_SOCKET;
    bp_socket peer = BP_NET_INVALID_SOCKET;
    bp_socket connection = BP_NET_INVALID_SOCKET;
    int socket_created = 0;
    int passed = 0;
#ifdef _WIN32
    unsigned process = (unsigned)_getpid();
    const char slash = '\\';
#else
    unsigned process = (unsigned)getpid();
    const char slash = '/';
#endif
    int written = snprintf(address.sun_path, sizeof(address.sun_path), "%s%cnet-test-%u.sock",
                           directory, slash, process);
    if (written <= 0 || (size_t)written >= sizeof(address.sun_path) ||
        !bp_net_valid_unix_path(address.sun_path)) {
        return 0;
    }
    address.sun_family = AF_UNIX;
    bridge = socket(AF_UNIX, SOCK_STREAM, 0);
#if defined(__FreeBSD__) || defined(__APPLE__)
    bp_socket_length address_length = (bp_socket_length)(offsetof(struct sockaddr_un, sun_path) + (size_t)written);
    address.sun_len = (unsigned char)address_length;
#else
    bp_socket_length address_length = (bp_socket_length)sizeof(address);
#endif
    if (bridge == BP_NET_INVALID_SOCKET || bind(bridge, (struct sockaddr *)&address, address_length) != 0) {
        goto cleanup;
    }
    socket_created = 1;
    uint64_t deadline = bp_net_deadline_after(2000);
    if (listen(bridge, 1) != 0 || bp_net_set_nonblocking(bridge, NULL) != BP_NET_OK ||
        bp_net_connect_unix(address.sun_path, deadline, &connection, NULL) != BP_NET_OK) {
        goto cleanup;
    }
    struct bp_net_watch wait_bridge = {bridge, BP_NET_READ, 0};
    if (bp_net_wait(&wait_bridge, 1, deadline, NULL) != BP_NET_OK) {
        goto cleanup;
    }
    peer = accept(bridge, NULL, NULL);
    if (peer == BP_NET_INVALID_SOCKET || bp_net_set_nonblocking(peer, NULL) != BP_NET_OK ||
        bp_net_send_full(connection, "bridge", 6, deadline, NULL) != BP_NET_OK ||
        bp_net_send_full(tcp_client, "tcp", 3, deadline, NULL) != BP_NET_OK) {
        goto cleanup;
    }
    struct bp_net_watch mixed[] = {{peer, BP_NET_READ, 0}, {tcp_server, BP_NET_READ, 0}};
    passed = bp_net_wait(mixed, 2, deadline, NULL) == BP_NET_OK &&
        (mixed[0].ready == BP_NET_READ || mixed[1].ready == BP_NET_READ) &&
        read_expected(peer, "bridge", deadline) && read_expected(tcp_server, "tcp", deadline);
#ifndef _WIN32
    passed &= report("partial full-write meets the deadline under AF_UNIX backpressure",
                     passed && backpressure(connection, peer));
#endif

cleanup:
    bp_net_close(peer);
    bp_net_close(connection);
    bp_net_close(bridge);
    if (socket_created && remove(address.sun_path) != 0) {
        passed = 0;
    }
    return passed;
}

int main(int argc, char **argv)
{
    if (argc != 2 || bp_net_init(NULL) != BP_NET_OK) {
        return 1;
    }

    bp_socket client4, server4, client6, server6;
    int passed = report("TCP IPv4 loopback and exact accept address", tcp_pair(AF_INET, 0, &client4, &server4));
    passed &= report("TCP IPv6 loopback and exact accept address", tcp_pair(AF_INET6, 0, &client6, &server6));
    passed &= report("exact refused socket error", refused());
    passed &= report("AF_UNIX and TCP together in one native wait",
                     mixed_pair(argv[1], client4, server4));

    uint64_t deadline = bp_net_deadline_after(75);
    struct bp_net_watch watch = {server6, BP_NET_READ, 0};
    int timed_out = bp_net_wait(&watch, 1, deadline, NULL) == BP_NET_UNAVAILABLE &&
        watch.ready == 0 && bp_net_now_ms() >= deadline;
    passed &= report("pending read exhausts the original deadline", timed_out);
    deadline = bp_net_deadline_after(2000);
    char extra;
    size_t count;
    int half_close = bp_net_send_full(client6, "voice", 5, deadline, NULL) == BP_NET_OK &&
        bp_net_shutdown_write(client6, NULL) == BP_NET_OK && read_expected(server6, "voice", deadline) &&
        bp_net_wait(&watch, 1, deadline, NULL) == BP_NET_OK &&
        bp_net_recv(server6, &extra, sizeof(extra), &count, NULL) == BP_NET_EOF && count == 0 &&
        bp_net_send_full(server6, "reply", 5, deadline, NULL) == BP_NET_OK &&
        read_expected(client6, "reply", deadline);
    passed &= report("full write and half-close preserve reply direction", half_close);

    const char *rejected[] = {"127.1:443", "127.0.0.1:", "127.0.0.1:0", "127.0.0.1:65536",
                              "::1:443", "[::1]443", "[::1]:-1", "user@localhost:443"};
    int rejected_all = 1;
    for (size_t i = 0; i < sizeof(rejected) / sizeof(rejected[0]); ++i) {
        bp_socket invalid;
        rejected_all &= bp_net_dial_tcp(rejected[i], deadline, &invalid, NULL) == BP_NET_FAILED &&
            invalid == BP_NET_INVALID_SOCKET;
    }
    passed &= report("strict bounded endpoint parse", rejected_all);
    passed &= report("relative and too-long AF_UNIX paths rejected",
                     !bp_net_valid_unix_path("relative.sock") &&
                     !bp_net_valid_unix_path("/012345678901234567890123456789012345678901234567890123456789"
                                             "012345678901234567890123456789012345678901234567890123456789"));
    bp_socket name_client, name_server;
    passed &= report("local name resolves with the original TCP deadline",
                     tcp_pair(AF_INET, 1, &name_client, &name_server));
    bp_socket expired;
    passed &= report("expired deadline stops before DNS and connect",
                     bp_net_dial_tcp("localhost:443", bp_net_now_ms(), &expired, NULL) == BP_NET_UNAVAILABLE &&
                     expired == BP_NET_INVALID_SOCKET);

    bp_net_close(name_client);
    bp_net_close(name_server);
    bp_net_close(client4);
    bp_net_close(server4);
    bp_net_close(client6);
    bp_net_close(server6);
    bp_net_cleanup();
    return passed ? 0 : 1;
}
