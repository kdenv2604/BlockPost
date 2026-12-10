/* SPDX-License-Identifier: MIT */

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#else
#define _POSIX_C_SOURCE 200809L
#endif

#include "stdio-bridge.h"

#include <errno.h>
#include <stdio.h>
#include <string.h>

#include <openssl/crypto.h>

#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#include <windows.h>
typedef HANDLE bp_thread;
typedef LPTHREAD_START_ROUTINE bp_thread_entry;
typedef volatile LONG bp_bridge_flag;
#define BP_THREAD_ENTRY DWORD WINAPI
#define BP_THREAD_DONE 0
#else
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
typedef pthread_t bp_thread;
typedef void *(*bp_thread_entry)(void *);
typedef atomic_int bp_bridge_flag;
#define BP_THREAD_ENTRY void *
#define BP_THREAD_DONE NULL
#endif

enum { BP_STDIO_BLOCK = 16384 };

struct bp_stdio_bridge {
    bp_socket relay;
    bp_socket worker;
    bp_thread input_thread;
    bp_thread output_thread;
    int input_started;
    int output_started;
    int emit_close_notify;
    bp_bridge_flag stopping;
    bp_bridge_flag failed;
    bp_bridge_flag authenticated_output;
    bp_bridge_flag output_complete;
    unsigned char input[BP_STDIO_BLOCK];
    unsigned char output[BP_STDIO_BLOCK];
};

static void bp_flag_set(bp_bridge_flag *flag)
{
#ifdef _WIN32
    (void)InterlockedExchange(flag, 1);
#else
    atomic_store(flag, 1);
#endif
}

static int bp_flag_read(bp_bridge_flag *flag)
{
#ifdef _WIN32
    return InterlockedCompareExchange(flag, 0, 0) != 0;
#else
    return atomic_load(flag) != 0;
#endif
}

static void bp_shutdown_socket(bp_socket socket)
{
    if (socket != BP_NET_INVALID_SOCKET) {
#ifdef _WIN32
        (void)shutdown(socket, SD_BOTH);
#else
        (void)shutdown(socket, SHUT_RDWR);
#endif
    }
}

int bp_stdio_prepare(void)
{
#ifdef _WIN32
    if (_setmode(_fileno(stdin), _O_BINARY) < 0 ||
        _setmode(_fileno(stdout), _O_BINARY) < 0 ||
        _setmode(_fileno(stderr), _O_BINARY) < 0)
        return 0;
#else
    struct sigaction action;
    memset(&action, 0, sizeof(action));
    action.sa_handler = SIG_IGN;
    if (sigemptyset(&action.sa_mask) != 0 || sigaction(SIGPIPE, &action, NULL) != 0)
        return 0;
#endif
    return setvbuf(stdin, NULL, _IONBF, 0) == 0 &&
           setvbuf(stdout, NULL, _IONBF, 0) == 0;
}

#ifdef _WIN32
static bp_socket bp_loopback_socket(void)
{
    const int exclusive = 1;
    /* Winsock-сокет без OVERLAPPED задерживает send, пока другой поток
       ждёт чтения, даже при FIONBIO. С флагом оба направления работают
       одновременно. */
    const bp_socket result = WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP,
                                      NULL, 0,
                                      WSA_FLAG_NO_HANDLE_INHERIT | WSA_FLAG_OVERLAPPED);

    if (result != BP_NET_INVALID_SOCKET &&
        setsockopt(result, SOL_SOCKET, SO_EXCLUSIVEADDRUSE,
                   (const char *)&exclusive, (int)sizeof(exclusive)) != 0) {
        bp_net_close(result);
        return BP_NET_INVALID_SOCKET;
    }
    return result;
}

static int bp_bind_loopback(bp_socket socket, struct sockaddr_in *address)
{
    int size = (int)sizeof(*address);
    memset(address, 0, sizeof(*address));
    address->sin_family = AF_INET;
    address->sin_addr.s_addr = htonl(0x7f000001u);
    return bind(socket, (const struct sockaddr *)address, size) == 0 &&
           getsockname(socket, (struct sockaddr *)address, &size) == 0 &&
           size == (int)sizeof(*address);
}

static bp_socket bp_accept_bound_connector(bp_socket listener,
                                           const struct sockaddr_in *origin)
{
    const uint64_t deadline = bp_net_deadline_after(5000U);

    for (;;) {
        struct bp_net_watch watch = {listener, BP_NET_READ, 0};
        struct sockaddr_in peer;
        int size = (int)sizeof(peer);
        bp_socket accepted;

        if (bp_net_now_ms() >= deadline ||
            bp_net_wait(&watch, 1, deadline, NULL) != BP_NET_OK)
            break;
        accepted = accept(listener, (struct sockaddr *)&peer, &size);
        if (accepted == BP_NET_INVALID_SOCKET) {
            if (WSAGetLastError() == WSAEWOULDBLOCK)
                continue;
            break;
        }
        /* Оба порта заняты нами эксклюзивно. Чужой процесс не может
           замаскировать случайное входящее соединение под нашу пару. */
        if (size == (int)sizeof(peer) && peer.sin_family == AF_INET &&
            peer.sin_addr.s_addr == origin->sin_addr.s_addr &&
            peer.sin_port == origin->sin_port) {
            if (bp_net_set_nonblocking(accepted, NULL) == BP_NET_OK &&
                SetHandleInformation((HANDLE)accepted, HANDLE_FLAG_INHERIT, 0) != 0)
                return accepted;
            bp_net_close(accepted);
            break;
        }
        bp_net_close(accepted);
    }
    return BP_NET_INVALID_SOCKET;
}

static int bp_socket_pair(struct bp_stdio_bridge *bridge)
{
    bp_socket listener = bp_loopback_socket();
    struct sockaddr_in destination;
    struct sockaddr_in origin;
    u_long nonblocking = 1;

    if (listener == BP_NET_INVALID_SOCKET)
        return 0;
    bridge->relay = bp_loopback_socket();
    if (bridge->relay != BP_NET_INVALID_SOCKET &&
        bp_bind_loopback(listener, &destination) &&
        bp_bind_loopback(bridge->relay, &origin) &&
        ioctlsocket(listener, FIONBIO, &nonblocking) == 0 &&
        ioctlsocket(bridge->relay, FIONBIO, &nonblocking) == 0 &&
        listen(listener, 8) == 0) {
        int connected = connect(bridge->relay, (const struct sockaddr *)&destination,
                                (int)sizeof(destination));
        if (connected == 0 || (connected == SOCKET_ERROR &&
                               WSAGetLastError() == WSAEWOULDBLOCK))
            bridge->worker = bp_accept_bound_connector(listener, &origin);
    }
    bp_net_close(listener);
    return bridge->worker != BP_NET_INVALID_SOCKET;
}
#else
static int bp_socket_pair(struct bp_stdio_bridge *bridge)
{
    bp_socket sockets[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) != 0)
        return 0;
    bridge->relay = sockets[0];
    bridge->worker = sockets[1];
    return fcntl(bridge->relay, F_SETFD, FD_CLOEXEC) == 0 &&
           fcntl(bridge->worker, F_SETFD, FD_CLOEXEC) == 0;
}
#endif

static int bp_read_input(unsigned char *bytes, size_t *count)
{
#ifdef _WIN32
    const HANDLE input = (HANDLE)_get_osfhandle(_fileno(stdin));
    DWORD received = 0;

    if (!ReadFile(input, bytes, BP_STDIO_BLOCK, &received, NULL)) {
        const DWORD error = GetLastError();
        if (error != ERROR_BROKEN_PIPE && error != ERROR_HANDLE_EOF)
            return 0;
        received = 0;
    }
#else
    ssize_t received;
    do {
        received = read(STDIN_FILENO, bytes, BP_STDIO_BLOCK);
    } while (received < 0 && errno == EINTR);
    if (received < 0)
        return 0;
#endif
    *count = (size_t)received;
    return 1;
}

static int bp_write_file(FILE *file, const unsigned char *bytes, size_t count)
{
#ifdef _WIN32
    const HANDLE handle = (HANDLE)_get_osfhandle(_fileno(file));
#else
    const int fd = fileno(file);
#endif
    while (count != 0U) {
#ifdef _WIN32
        DWORD written = 0;
        if (!WriteFile(handle, bytes, (DWORD)count, &written, NULL) || written == 0U)
            return 0;
#else
        ssize_t written;
        do {
            written = write(fd, bytes, count);
        } while (written < 0 && errno == EINTR);
        if (written <= 0)
            return 0;
#endif
        bytes += (size_t)written;
        count -= (size_t)written;
    }
    return 1;
}

static void bp_worker_failed(struct bp_stdio_bridge *bridge)
{
    if (!bp_flag_read(&bridge->stopping)) {
        bp_flag_set(&bridge->failed);
        bp_shutdown_socket(bridge->worker);
    }
}

#ifdef _WIN32
static int bp_wait_worker_socket(struct bp_stdio_bridge *bridge, unsigned interest)
{
    /* Короткий срок ожидания позволяет остановиться, даже если
       shutdown не разбудил WSAPoll. */
    while (!bp_flag_read(&bridge->stopping)) {
        struct bp_net_watch watch = {bridge->worker, interest, 0};
        enum bp_net_result result = bp_net_wait(&watch, 1, bp_net_deadline_after(1000U),
                                               NULL);
        if (result == BP_NET_OK)
            return 1;
        if (result != BP_NET_UNAVAILABLE)
            break;
    }
    return 0;
}
#endif

static BP_THREAD_ENTRY bp_copy_input(void *argument)
{
    struct bp_stdio_bridge *bridge = argument;

    while (!bp_flag_read(&bridge->stopping)) {
        size_t count;
        size_t sent = 0;

        if (!bp_read_input(bridge->input, &count))
            goto failed;
        if (count == 0U) {
            if (bp_net_shutdown_write(bridge->worker, NULL) != BP_NET_OK)
                goto failed;
            return BP_THREAD_DONE;
        }
        while (sent < count) {
            size_t chunk = 0;
            enum bp_net_result result = bp_net_send(bridge->worker, bridge->input + sent,
                                                   count - sent, &chunk, NULL);
#ifdef _WIN32
            if (result == BP_NET_AGAIN && bp_wait_worker_socket(bridge, BP_NET_WRITE))
                continue;
#endif
            if (result != BP_NET_OK || chunk == 0U)
                goto failed;
            sent += chunk;
        }
        OPENSSL_cleanse(bridge->input, count);
    }
    return BP_THREAD_DONE;

failed:
    bp_worker_failed(bridge);
    return BP_THREAD_DONE;
}

static BP_THREAD_ENTRY bp_copy_output(void *argument)
{
    static const unsigned char marker[] = "BLOCKPOST_TLS_CLOSE_NOTIFY\n";
    struct bp_stdio_bridge *bridge = argument;

    while (!bp_flag_read(&bridge->stopping)) {
        size_t count = 0;
        enum bp_net_result result = bp_net_recv(bridge->worker, bridge->output,
                                              sizeof(bridge->output), &count,
                                              NULL);

#ifdef _WIN32
        if (result == BP_NET_AGAIN && bp_wait_worker_socket(bridge, BP_NET_READ))
            continue;
#endif
        if (result == BP_NET_EOF) {
            /* Полузакрытие сокета само по себе не подтверждает TLS EOF. */
            if (!bp_flag_read(&bridge->authenticated_output) ||
                bp_flag_read(&bridge->stopping) || bp_flag_read(&bridge->failed))
                goto failed;
            if ((bridge->emit_close_notify &&
                 !bp_write_file(stderr, marker, sizeof(marker) - 1U)) ||
                fclose(stdout) != 0)
                goto failed;
            bp_flag_set(&bridge->output_complete);
            return BP_THREAD_DONE;
        }
        if (result != BP_NET_OK || count == 0U ||
            !bp_write_file(stdout, bridge->output, count))
            goto failed;
        OPENSSL_cleanse(bridge->output, count);
    }
    return BP_THREAD_DONE;

failed:
    bp_worker_failed(bridge);
    return BP_THREAD_DONE;
}

static int bp_start_worker(bp_thread *thread, bp_thread_entry entry, void *argument)
{
#ifdef _WIN32
    *thread = CreateThread(NULL, 0, entry, argument, 0, NULL);
    return *thread != NULL;
#else
    return pthread_create(thread, NULL, entry, argument) == 0;
#endif
}

static int bp_join_worker(bp_thread thread, int cancel)
{
#ifdef _WIN32
    DWORD state;
    if (cancel) {
        /* Повторяем отмену, если поток начал ReadFile/WriteFile между
           установкой stopping и первой попыткой CancelSynchronousIo. */
        while ((state = WaitForSingleObject(thread, 25)) == WAIT_TIMEOUT)
            (void)CancelSynchronousIo(thread);
    } else {
        state = WaitForSingleObject(thread, INFINITE);
    }
    if (state != WAIT_OBJECT_0)
        return 0;
    (void)CloseHandle(thread);
    return 1;
#else
    if (cancel)
        (void)pthread_cancel(thread);
    return pthread_join(thread, NULL) == 0;
#endif
}

int bp_stdio_bridge_start(struct bp_stdio_bridge **bridge, bp_socket *relay_socket,
                          int emit_close_notify)
{
    struct bp_stdio_bridge *state;

    if (bridge == NULL || relay_socket == NULL)
        return 0;
    *bridge = NULL;
    *relay_socket = BP_NET_INVALID_SOCKET;
    if (emit_close_notify != 0 && emit_close_notify != 1)
        return 0;
    state = OPENSSL_zalloc(sizeof(*state));
    if (state == NULL)
        return 0;
    state->relay = BP_NET_INVALID_SOCKET;
    state->worker = BP_NET_INVALID_SOCKET;
    state->emit_close_notify = emit_close_notify;
#ifndef _WIN32
    atomic_init(&state->stopping, 0);
    atomic_init(&state->failed, 0);
    atomic_init(&state->authenticated_output, 0);
    atomic_init(&state->output_complete, 0);
#endif
    if (!bp_socket_pair(state) || bp_net_set_nonblocking(state->relay, NULL) != BP_NET_OK)
        goto failed;
    state->output_started = bp_start_worker(&state->output_thread, bp_copy_output, state);
    if (!state->output_started)
        goto failed;
    state->input_started = bp_start_worker(&state->input_thread, bp_copy_input, state);
    if (!state->input_started)
        goto failed;
    *bridge = state;
    *relay_socket = state->relay;
    return 1;

failed:
    (void)bp_stdio_bridge_finish(state, 0);
    return 0;
}

int bp_stdio_bridge_close_authenticated_output(void *argument)
{
    struct bp_stdio_bridge *bridge = argument;

    if (bridge == NULL || bp_flag_read(&bridge->stopping) ||
        bp_flag_read(&bridge->failed))
        return 0;
    if (bp_flag_read(&bridge->authenticated_output))
        return 1;
    bp_flag_set(&bridge->authenticated_output);
    if (bp_net_shutdown_write(bridge->relay, NULL) == BP_NET_OK)
        return 1;
    bp_worker_failed(bridge);
    return 0;
}

int bp_stdio_bridge_finish(struct bp_stdio_bridge *bridge, int relay_succeeded)
{
    int passed;
    int output_joined;
    int input_joined;

    if (bridge == NULL)
        return 0;
    passed = relay_succeeded && bp_flag_read(&bridge->authenticated_output) &&
             !bp_flag_read(&bridge->failed);
    if (!passed) {
        bp_flag_set(&bridge->stopping);
        bp_shutdown_socket(bridge->worker);
        bp_shutdown_socket(bridge->relay);
    }
    output_joined = !bridge->output_started ||
                    bp_join_worker(bridge->output_thread, !passed);
    bp_flag_set(&bridge->stopping);
    bp_shutdown_socket(bridge->worker);
    bp_shutdown_socket(bridge->relay);
    input_joined = !bridge->input_started || bp_join_worker(bridge->input_thread, 1);
    if (!output_joined || !input_joined)
        return 0;
    passed = passed && bp_flag_read(&bridge->output_complete) &&
             !bp_flag_read(&bridge->failed);
    bp_net_close(bridge->worker);
    bp_net_close(bridge->relay);
    OPENSSL_clear_free(bridge, sizeof(*bridge));
    return passed;
}
