/* SPDX-License-Identifier: MIT */
#ifndef _WIN32
#ifdef __APPLE__
#define _DARWIN_C_SOURCE
#endif
#define _POSIX_C_SOURCE 200809L
#endif

#include "net-socket.h"

#include <limits.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <afunix.h>
#include <process.h>
#include <windows.h>
#include <ws2tcpip.h>
#define NET_INVALID WSAEINVAL
#define NET_INTERRUPTED WSAEINTR
#define NET_TIMEOUT WSAETIMEDOUT
#define NET_REFUSED WSAECONNREFUSED
#define NET_HOST_UNREACHABLE WSAEHOSTUNREACH
#define NET_NETWORK_UNREACHABLE WSAENETUNREACH
#define NET_BAD_SOCKET WSAENOTSOCK
#define NET_UNSUPPORTED WSAEAFNOSUPPORT
#define NET_CLOSED WSAESHUTDOWN
#define NET_RESOURCES WSAENOBUFS
typedef int bp_io_count;
#else
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>
#define NET_INVALID EINVAL
#define NET_INTERRUPTED EINTR
#define NET_TIMEOUT ETIMEDOUT
#define NET_REFUSED ECONNREFUSED
#define NET_HOST_UNREACHABLE EHOSTUNREACH
#define NET_NETWORK_UNREACHABLE ENETUNREACH
#define NET_BAD_SOCKET EBADF
#define NET_UNSUPPORTED EAFNOSUPPORT
#define NET_CLOSED EPIPE
#define NET_RESOURCES ENOMEM
typedef ssize_t bp_io_count;
#endif

enum { BP_MAX_HOST = 254, BP_MAX_ENDPOINT = BP_MAX_HOST + 8, BP_MAX_WATCHES = 2,
       BP_MAX_DNS_WORKERS = 4 };

union bp_ip_address {
    struct sockaddr generic;
    struct sockaddr_in ipv4;
    struct sockaddr_in6 ipv6;
};

struct bp_ip_endpoint {
    union bp_ip_address address;
    int family;
    bp_socket_length length;
    char host[BP_MAX_HOST + 1];
    char service[6];
};

struct bp_dns_request {
#ifdef _WIN32
    SRWLOCK lock;
    CONDITION_VARIABLE completed;
#else
    pthread_mutex_t lock;
    pthread_cond_t completed;
#endif
    int done;
    int abandoned;
    int error;
    int protocol;
    struct addrinfo *addresses;
    char host[BP_MAX_HOST + 1];
    char service[6];
};

#ifdef _WIN32
static SRWLOCK dns_pool_lock = SRWLOCK_INIT;
#else
static pthread_mutex_t dns_pool_lock = PTHREAD_MUTEX_INITIALIZER;
#endif
static unsigned dns_workers;

static enum bp_net_result result(enum bp_net_result status, int error, int *native_error)
{
    if (native_error != NULL) {
        *native_error = error;
    }
    return status;
}

static int socket_error(void)
{
#ifdef _WIN32
    return WSAGetLastError();
#else
    return errno;
#endif
}

static int would_block(int error)
{
#ifdef _WIN32
    return error == WSAEWOULDBLOCK;
#else
    return error == EAGAIN || error == EWOULDBLOCK;
#endif
}

enum bp_net_result bp_net_init(int *native_error)
{
#ifdef _WIN32
    WSADATA data;
    int error = WSAStartup(MAKEWORD(2, 2), &data);
    if (error != 0) {
        return result(BP_NET_FAILED, error, native_error);
    }
    if (data.wVersion != MAKEWORD(2, 2)) {
        WSACleanup();
        return result(BP_NET_FAILED, WSAVERNOTSUPPORTED, native_error);
    }
#endif
    return result(BP_NET_OK, 0, native_error);
}

void bp_net_cleanup(void)
{
#ifdef _WIN32
    WSACleanup();
#endif
}

void bp_net_close(bp_socket socket)
{
    if (socket != BP_NET_INVALID_SOCKET) {
#ifdef _WIN32
        closesocket(socket);
#else
        close(socket);
#endif
    }
}

enum bp_net_result bp_net_set_nonblocking(bp_socket socket, int *native_error)
{
#ifdef _WIN32
    u_long enabled = 1;
    if (ioctlsocket(socket, FIONBIO, &enabled) != 0) {
#else
    int flags = fcntl(socket, F_GETFL);
    if (flags < 0 || fcntl(socket, F_SETFL, flags | O_NONBLOCK) < 0) {
#endif
        return result(BP_NET_FAILED, socket_error(), native_error);
    }
    return result(BP_NET_OK, 0, native_error);
}

static enum bp_net_result prepare_socket(bp_socket socket, int *native_error)
{
#ifdef _WIN32
    if (!SetHandleInformation((HANDLE)socket, HANDLE_FLAG_INHERIT, 0)) {
        return result(BP_NET_FAILED, (int)GetLastError(), native_error);
    }
#else
    if (fcntl(socket, F_SETFD, FD_CLOEXEC) < 0) {
        return result(BP_NET_FAILED, socket_error(), native_error);
    }
#endif
    return bp_net_set_nonblocking(socket, native_error);
}

static bp_socket open_socket(int family, int protocol)
{
    const int type = protocol == IPPROTO_UDP ? SOCK_DGRAM : SOCK_STREAM;
#ifdef _WIN32
    DWORD flags = WSA_FLAG_NO_HANDLE_INHERIT;
    if (type == SOCK_DGRAM)
        flags |= WSA_FLAG_OVERLAPPED;
    return WSASocketW(family, type, protocol, NULL, 0, flags);
#else
    return socket(family, type, protocol);
#endif
}

uint64_t bp_net_now_ms(void)
{
#ifdef _WIN32
    return GetTickCount64();
#else
    struct timespec time;
    if (clock_gettime(CLOCK_MONOTONIC, &time) != 0) {
        return UINT64_MAX;
    }
    return (uint64_t)time.tv_sec * UINT64_C(1000) + (uint64_t)time.tv_nsec / UINT64_C(1000000);
#endif
}

uint64_t bp_net_deadline_after(uint32_t timeout_ms)
{
    uint64_t now = bp_net_now_ms();
    return now == UINT64_MAX ? 0 : now + timeout_ms;
}

static enum bp_net_result time_left(uint64_t deadline, int *milliseconds, int *native_error)
{
    if (deadline == UINT64_MAX) {
        *milliseconds = -1;
        return result(BP_NET_OK, 0, native_error);
    }
    uint64_t now = bp_net_now_ms();
    if (now == UINT64_MAX) {
        return result(BP_NET_FAILED, socket_error(), native_error);
    }
    if (now >= deadline) {
        return result(BP_NET_UNAVAILABLE, NET_TIMEOUT, native_error);
    }
    uint64_t remaining = deadline - now;
    *milliseconds = remaining > INT_MAX ? INT_MAX : (int)remaining;
    return result(BP_NET_OK, 0, native_error);
}

enum bp_net_result bp_net_wait(struct bp_net_watch *watches, size_t count,
                               uint64_t deadline_ms, int *native_error)
{
#ifdef _WIN32
    WSAPOLLFD pollfds[BP_MAX_WATCHES];
#else
    struct pollfd pollfds[BP_MAX_WATCHES];
#endif
    if (watches == NULL || count == 0 || count > BP_MAX_WATCHES) {
        return result(BP_NET_FAILED, NET_INVALID, native_error);
    }
    for (size_t i = 0; i < count; ++i) {
        watches[i].ready = 0;
    }
    for (size_t i = 0; i < count; ++i) {
        unsigned interests = watches[i].interests;
        if (watches[i].socket == BP_NET_INVALID_SOCKET || interests == 0 ||
            (interests & ~(unsigned)(BP_NET_READ | BP_NET_WRITE)) != 0) {
            return result(BP_NET_FAILED, NET_INVALID, native_error);
        }
        pollfds[i].fd = watches[i].socket;
        pollfds[i].events = (short)(((interests & BP_NET_READ) != 0 ? POLLRDNORM : 0) |
                                    ((interests & BP_NET_WRITE) != 0 ? POLLWRNORM : 0));
        pollfds[i].revents = 0;
    }

    for (;;) {
        int timeout;
        enum bp_net_result budget = time_left(deadline_ms, &timeout, native_error);
        if (budget != BP_NET_OK) {
            return budget;
        }
#ifdef _WIN32
        int ready_count = WSAPoll(pollfds, (ULONG)count, timeout);
#else
        int ready_count = poll(pollfds, (nfds_t)count, timeout);
#endif
        if (ready_count < 0) {
            int error = socket_error();
            if (error != NET_INTERRUPTED) {
                return result(BP_NET_FAILED, error, native_error);
            }
            continue;
        }
        if (ready_count == 0) {
            continue;
        }

        for (size_t i = 0; i < count; ++i) {
            if ((pollfds[i].revents & POLLNVAL) != 0) {
                return result(BP_NET_FAILED, NET_BAD_SOCKET, native_error);
            }
        }
        for (size_t i = 0; i < count; ++i) {
            short events = pollfds[i].revents;
            unsigned ready = 0;
            if ((events & (POLLRDNORM | POLLIN | POLLERR | POLLHUP)) != 0) {
                ready |= BP_NET_READ;
            }
            if ((events & (POLLWRNORM | POLLOUT | POLLERR | POLLHUP)) != 0) {
                ready |= BP_NET_WRITE;
            }
            watches[i].ready = ready & watches[i].interests;
        }
        return result(BP_NET_OK, 0, native_error);
    }
}

static enum bp_net_result connect_result(int error, int *native_error)
{
    if (error == NET_TIMEOUT || error == NET_REFUSED ||
        error == NET_HOST_UNREACHABLE || error == NET_NETWORK_UNREACHABLE) {
        return result(BP_NET_UNAVAILABLE, error, native_error);
    }
    return result(BP_NET_FAILED, error, native_error);
}

static int connect_pending(int error)
{
#ifdef _WIN32
    return error == WSAEWOULDBLOCK || error == WSAEINPROGRESS || error == WSAEALREADY;
#else
    return error == EINPROGRESS || error == EALREADY || error == EINTR;
#endif
}

static enum bp_net_result await_connect(bp_socket socket, uint64_t deadline_ms, int *native_error)
{
#ifdef _WIN32
    /* Для незавершённого connect select сообщает точный отказ через exceptfds.
     * WSAPoll отмечает такой отказ только начиная с Windows 10 2004. */
    for (;;) {
        fd_set writable, exceptional;
        FD_ZERO(&writable);
        FD_ZERO(&exceptional);
        FD_SET(socket, &writable);
        FD_SET(socket, &exceptional);
        int timeout;
        enum bp_net_result budget = time_left(deadline_ms, &timeout, native_error);
        if (budget != BP_NET_OK) {
            return budget;
        }
        struct timeval interval = {timeout / 1000, (timeout % 1000) * 1000L};
        int ready = select(0, NULL, &writable, &exceptional, timeout < 0 ? NULL : &interval);
        if (ready > 0) {
            break;
        }
        if (ready < 0) {
            int error = socket_error();
            if (error != NET_INTERRUPTED) {
                return result(BP_NET_FAILED, error, native_error);
            }
        }
    }
#else
    struct bp_net_watch watch = {socket, BP_NET_WRITE, 0};
    enum bp_net_result waited = bp_net_wait(&watch, 1, deadline_ms, native_error);
    if (waited != BP_NET_OK) {
        return waited;
    }
#endif
    int error = 0;
    bp_socket_length length = (bp_socket_length)sizeof(error);
    if (getsockopt(socket, SOL_SOCKET, SO_ERROR, (char *)&error, &length) != 0) {
        return result(BP_NET_FAILED, socket_error(), native_error);
    }
    return error == 0 ? result(BP_NET_OK, 0, native_error) : connect_result(error, native_error);
}

static enum bp_net_result connect_address(const struct sockaddr *address, bp_socket_length length,
                                          int family, int protocol, uint64_t deadline_ms, bp_socket *connected,
                                          int *native_error)
{
    int timeout;
    enum bp_net_result status = time_left(deadline_ms, &timeout, native_error);
    if (status != BP_NET_OK) {
        return status;
    }
    bp_socket socket = open_socket(family, protocol);
    if (socket == BP_NET_INVALID_SOCKET) {
        return result(BP_NET_FAILED, socket_error(), native_error);
    }

    status = prepare_socket(socket, native_error);
    if (status == BP_NET_OK && connect(socket, address, length) != 0) {
        int error = socket_error();
        status = connect_pending(error) ? await_connect(socket, deadline_ms, native_error)
                                        : connect_result(error, native_error);
    }
    if (status == BP_NET_OK) {
        status = time_left(deadline_ms, &timeout, native_error);
    }
    if (status == BP_NET_OK) {
        *connected = socket;
    } else {
        bp_net_close(socket);
    }
    return status;
}

/* Системный DNS может задержать поток дольше дедлайна. После истечения срока
 * рабочий поток сам освобождает запрос. Лимит удерживает число таких потоков. */
static int adjust_dns_workers(int reserve)
{
#ifdef _WIN32
    AcquireSRWLockExclusive(&dns_pool_lock);
#else
    pthread_mutex_lock(&dns_pool_lock);
#endif
    int allowed = !reserve || dns_workers < BP_MAX_DNS_WORKERS;
    if (allowed) {
        if (reserve) {
            ++dns_workers;
        } else {
            --dns_workers;
        }
    }
#ifdef _WIN32
    ReleaseSRWLockExclusive(&dns_pool_lock);
#else
    pthread_mutex_unlock(&dns_pool_lock);
#endif
    return allowed;
}

static int dns_request_init(struct bp_dns_request *request)
{
#ifdef _WIN32
    InitializeSRWLock(&request->lock);
    InitializeConditionVariable(&request->completed);
    return 0;
#else
    int error = pthread_mutex_init(&request->lock, NULL);
    if (error != 0) {
        return error;
    }
#ifdef __APPLE__
    error = pthread_cond_init(&request->completed, NULL);
#else
    pthread_condattr_t attributes;
    error = pthread_condattr_init(&attributes);
    if (error == 0) {
        error = pthread_condattr_setclock(&attributes, CLOCK_MONOTONIC);
        if (error == 0) {
            error = pthread_cond_init(&request->completed, &attributes);
        }
        pthread_condattr_destroy(&attributes);
    }
#endif
    if (error != 0) {
        pthread_mutex_destroy(&request->lock);
    }
    return error;
#endif
}

static void dns_request_free(struct bp_dns_request *request)
{
#ifndef _WIN32
    pthread_cond_destroy(&request->completed);
    pthread_mutex_destroy(&request->lock);
#endif
    if (request->addresses != NULL) {
        freeaddrinfo(request->addresses);
    }
    free(request);
}

static void dns_lock(struct bp_dns_request *request)
{
#ifdef _WIN32
    AcquireSRWLockExclusive(&request->lock);
#else
    pthread_mutex_lock(&request->lock);
#endif
}

static void dns_unlock(struct bp_dns_request *request)
{
#ifdef _WIN32
    ReleaseSRWLockExclusive(&request->lock);
#else
    pthread_mutex_unlock(&request->lock);
#endif
}

#ifdef _WIN32
static unsigned __stdcall dns_worker(void *state)
#else
static void *dns_worker(void *state)
#endif
{
    struct bp_dns_request *request = state;
    struct addrinfo hints = {0};
    struct addrinfo *addresses = NULL;
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = request->protocol == IPPROTO_UDP ? SOCK_DGRAM : SOCK_STREAM;
    hints.ai_protocol = request->protocol;
    hints.ai_flags = AI_NUMERICSERV;

    int error = 0;
    if (bp_net_init(&error) == BP_NET_OK) {
        error = getaddrinfo(request->host, request->service, &hints, &addresses);
#ifndef _WIN32
        if (error == EAI_SYSTEM) {
            error = errno;
        }
#endif
        bp_net_cleanup();
    }
    dns_lock(request);
    request->addresses = addresses;
    request->error = error;
    request->done = 1;
    int abandoned = request->abandoned;
    if (!abandoned) {
#ifdef _WIN32
        WakeConditionVariable(&request->completed);
#else
        pthread_cond_signal(&request->completed);
#endif
    }
    dns_unlock(request);
    if (abandoned) {
        dns_request_free(request);
    }
    adjust_dns_workers(0);
    return 0;
}

static int start_dns_worker(struct bp_dns_request *request)
{
#ifdef _WIN32
    uintptr_t handle = _beginthreadex(NULL, 0, dns_worker, request, 0, NULL);
    if (handle == 0) {
        return NET_RESOURCES;
    }
    CloseHandle((HANDLE)handle);
    return 0;
#else
    pthread_attr_t attributes;
    int error = pthread_attr_init(&attributes);
    if (error == 0) {
        error = pthread_attr_setdetachstate(&attributes, PTHREAD_CREATE_DETACHED);
        if (error == 0) {
            pthread_t thread;
            error = pthread_create(&thread, &attributes, dns_worker, request);
        }
        pthread_attr_destroy(&attributes);
    }
    return error;
#endif
}

static int dns_wait(struct bp_dns_request *request, uint64_t deadline_ms, int budget_ms)
{
#ifdef _WIN32
    (void)deadline_ms;
    if (SleepConditionVariableSRW(&request->completed, &request->lock,
                                  budget_ms < 0 ? INFINITE : (DWORD)budget_ms, 0)) {
        return 0;
    }
    DWORD error = GetLastError();
    return error == ERROR_TIMEOUT ? NET_TIMEOUT : (int)error;
#else
    if (deadline_ms == BP_NET_WAIT_FOREVER) {
        return pthread_cond_wait(&request->completed, &request->lock);
    }
#ifdef __APPLE__
    /* macOS не позволяет выбрать CLOCK_MONOTONIC для condition variable.
     * Передаём пересчитанный остаток через API относительного ожидания. */
    struct timespec remaining = {(time_t)(budget_ms / 1000),
                                 (long)(budget_ms % 1000) * 1000000L};
    return pthread_cond_timedwait_relative_np(&request->completed, &request->lock, &remaining);
#else
    (void)budget_ms;
    struct timespec deadline = {(time_t)(deadline_ms / UINT64_C(1000)),
                                (long)(deadline_ms % UINT64_C(1000)) * 1000000L};
    return pthread_cond_timedwait(&request->completed, &request->lock, &deadline);
#endif
#endif
}

static enum bp_net_result resolve_endpoint(const struct bp_ip_endpoint *endpoint,
                                           int protocol, uint64_t deadline_ms,
                                           struct addrinfo **addresses, int *native_error)
{
    int budget_ms;
    enum bp_net_result status = time_left(deadline_ms, &budget_ms, native_error);
    if (status != BP_NET_OK) {
        return status;
    }
    if (!adjust_dns_workers(1)) {
        return result(BP_NET_FAILED, NET_RESOURCES, native_error);
    }

    struct bp_dns_request *request = calloc(1, sizeof(*request));
    if (request == NULL) {
        adjust_dns_workers(0);
        return result(BP_NET_FAILED, NET_RESOURCES, native_error);
    }
    int error = dns_request_init(request);
    if (error != 0) {
        free(request);
        adjust_dns_workers(0);
        return result(BP_NET_FAILED, error, native_error);
    }
    memcpy(request->host, endpoint->host, sizeof(request->host));
    memcpy(request->service, endpoint->service, sizeof(request->service));
    request->protocol = protocol;
    error = start_dns_worker(request);
    if (error != 0) {
        dns_request_free(request);
        adjust_dns_workers(0);
        return result(BP_NET_FAILED, error, native_error);
    }

    dns_lock(request);
    while (!request->done) {
        status = time_left(deadline_ms, &budget_ms, native_error);
        if (status != BP_NET_OK) {
            request->abandoned = 1;
            dns_unlock(request);
            return status;
        }
        error = dns_wait(request, deadline_ms, budget_ms);
        if (error != 0 && error != NET_INTERRUPTED && error != NET_TIMEOUT) {
            if (request->done) {
                break;
            }
            request->abandoned = 1;
            dns_unlock(request);
            return result(BP_NET_FAILED, error, native_error);
        }
    }

    error = request->error;
    *addresses = request->addresses;
    request->addresses = NULL;
    dns_unlock(request);
    dns_request_free(request);
    if (error == 0 && *addresses != NULL) {
        return result(BP_NET_OK, 0, native_error);
    }
    if (*addresses != NULL) {
        freeaddrinfo(*addresses);
        *addresses = NULL;
    }
    if (error == NET_TIMEOUT) {
        return result(BP_NET_UNAVAILABLE, error, native_error);
    }
    return result(BP_NET_FAILED, error != 0 ? error : NET_UNSUPPORTED, native_error);
}

static size_t bounded_length(const char *text, size_t maximum)
{
    size_t length = 0;
    while (length < maximum && text[length] != '\0') {
        ++length;
    }
    return length;
}

static int ascii_alpha(char c)
{
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
}

static int ascii_digit(char c)
{
    return c >= '0' && c <= '9';
}

static int dns_name(const char *host, size_t size)
{
    size_t label = 0;
    int has_letter = 0;
    if (host[size - 1] == '.') {
        --size;
    }
    if (size > 253) {
        return 0;
    }
    for (size_t i = 0; i < size; ++i) {
        char c = host[i];
        if (c == '.') {
            if (label == 0 || host[i - 1] == '-') {
                return 0;
            }
            label = 0;
            continue;
        }
        if ((!ascii_alpha(c) && !ascii_digit(c) && (c != '-' || label == 0)) || ++label > 63) {
            return 0;
        }
        has_letter |= ascii_alpha(c);
    }
    /* Числоподобные строки могут разбираться как неканонические IPv4 обычным DNS API. */
    return label != 0 && host[size - 1] != '-' && has_letter;
}

static int parse_endpoint(const char *endpoint, int allow_zero_port, struct bp_ip_endpoint *parsed)
{
    if (endpoint == NULL) {
        return NET_INVALID;
    }
    size_t size = bounded_length(endpoint, BP_MAX_ENDPOINT + 1);
    if (size == 0 || size > BP_MAX_ENDPOINT) {
        return NET_INVALID;
    }
    int bracketed = endpoint[0] == '[';
    const char *start = endpoint + bracketed;
    const char *separator = strchr(start, bracketed ? ']' : ':');
    if (separator == NULL || separator == start || (bracketed && separator[1] != ':')) {
        return NET_INVALID;
    }
    size_t host_length = (size_t)(separator - start);
    const char *port_text = separator + 1 + bracketed;
    size_t port_length = (size_t)(endpoint + size - port_text);
    if (host_length > BP_MAX_HOST || port_length == 0 || port_length > 5) {
        return NET_INVALID;
    }
    unsigned port = 0;
    for (size_t i = 0; i < port_length; ++i) {
        if (!ascii_digit(port_text[i])) {
            return NET_INVALID;
        }
        port = port * 10U + (unsigned)(port_text[i] - '0');
    }
    if ((!allow_zero_port && port == 0) || port > UINT16_MAX) {
        return NET_INVALID;
    }

    memset(parsed, 0, sizeof(*parsed));
    char *host = parsed->host;
    union bp_ip_address *address = &parsed->address;
    memcpy(host, start, host_length);
    memcpy(parsed->service, port_text, port_length);
    if (bracketed && inet_pton(AF_INET6, host, &address->ipv6.sin6_addr) == 1) {
        parsed->family = AF_INET6;
        address->ipv6.sin6_family = AF_INET6;
        address->ipv6.sin6_port = htons((uint16_t)port);
        parsed->length = (bp_socket_length)sizeof(address->ipv6);
#if defined(__FreeBSD__) || defined(__APPLE__)
        address->ipv6.sin6_len = (unsigned char)sizeof(address->ipv6);
#endif
        return 0;
    }
    if (!bracketed && inet_pton(AF_INET, host, &address->ipv4.sin_addr) == 1) {
        parsed->family = AF_INET;
        address->ipv4.sin_family = AF_INET;
        address->ipv4.sin_port = htons((uint16_t)port);
        parsed->length = (bp_socket_length)sizeof(address->ipv4);
#if defined(__FreeBSD__) || defined(__APPLE__)
        address->ipv4.sin_len = (unsigned char)sizeof(address->ipv4);
#endif
        return 0;
    }
    return !bracketed && dns_name(host, host_length) ? 0 : NET_INVALID;
}

static enum bp_net_result dial_ip(const char *endpoint, int protocol, uint64_t deadline_ms,
                                 bp_socket *connected, int *native_error)
{
    if (connected == NULL) {
        return result(BP_NET_FAILED, NET_INVALID, native_error);
    }
    *connected = BP_NET_INVALID_SOCKET;
    struct bp_ip_endpoint parsed;
    int error = parse_endpoint(endpoint, 0, &parsed);
    if (error != 0) {
        return result(BP_NET_FAILED, error, native_error);
    }
    if (parsed.length != 0) {
        return connect_address(&parsed.address.generic, parsed.length, parsed.family, protocol, deadline_ms,
                               connected, native_error);
    }

    struct addrinfo *addresses = NULL;
    enum bp_net_result status = resolve_endpoint(&parsed, protocol, deadline_ms, &addresses, native_error);
    if (status != BP_NET_OK) {
        return status;
    }
    status = result(BP_NET_FAILED, NET_UNSUPPORTED, native_error);
    for (const struct addrinfo *address = addresses; address != NULL; address = address->ai_next) {
        if ((address->ai_family == AF_INET || address->ai_family == AF_INET6) && address->ai_addr != NULL) {
            status = connect_address(address->ai_addr, (bp_socket_length)address->ai_addrlen, address->ai_family,
                                     protocol, deadline_ms, connected, native_error);
            if (status != BP_NET_UNAVAILABLE) {
                break;
            }
        }
    }
    freeaddrinfo(addresses);
    return status;
}

enum bp_net_result bp_net_dial_tcp(const char *endpoint, uint64_t deadline_ms,
                                   bp_socket *connected, int *native_error)
{
    return dial_ip(endpoint, IPPROTO_TCP, deadline_ms, connected, native_error);
}

enum bp_net_result bp_net_dial_udp(const char *endpoint, uint64_t deadline_ms,
                                   bp_socket *connected, int *native_error)
{
    return dial_ip(endpoint, IPPROTO_UDP, deadline_ms, connected, native_error);
}

static enum bp_net_result bind_ip(const char *endpoint, int protocol, int backlog,
                                 bp_socket *listener, int *native_error)
{
    if (listener == NULL) {
        return result(BP_NET_FAILED, NET_INVALID, native_error);
    }
    *listener = BP_NET_INVALID_SOCKET;
    struct bp_ip_endpoint parsed;
    int error = parse_endpoint(endpoint, 1, &parsed);
    if (error != 0 || (protocol == IPPROTO_TCP && backlog <= 0)) {
        return result(BP_NET_FAILED, error != 0 ? error : NET_INVALID, native_error);
    }
    if (parsed.length == 0) {
        return result(BP_NET_FAILED, NET_UNSUPPORTED, native_error);
    }

    bp_socket socket = open_socket(parsed.family, protocol);
    if (socket == BP_NET_INVALID_SOCKET) {
        return result(BP_NET_FAILED, socket_error(), native_error);
    }
    enum bp_net_result status = prepare_socket(socket, native_error);
    const int enabled = 1;
#ifdef _WIN32
    const int option = SO_EXCLUSIVEADDRUSE;
#else
    /* UDP не делит локальный адрес с другим слушателем. */
    const int option = protocol == IPPROTO_TCP ? SO_REUSEADDR : 0;
#endif
    if (status == BP_NET_OK && option != 0 &&
        setsockopt(socket, SOL_SOCKET, option, (const char *)&enabled, sizeof(enabled)) != 0) {
        status = result(BP_NET_FAILED, socket_error(), native_error);
    }
    if (status == BP_NET_OK &&
        (bind(socket, &parsed.address.generic, parsed.length) != 0 ||
         (protocol == IPPROTO_TCP && listen(socket, backlog) != 0))) {
        status = result(BP_NET_FAILED, socket_error(), native_error);
    }
    if (status == BP_NET_OK) {
        *listener = socket;
    } else {
        bp_net_close(socket);
    }
    return status;
}

enum bp_net_result bp_net_listen_tcp(const char *endpoint, int backlog,
                                     bp_socket *listener, int *native_error)
{
    return bind_ip(endpoint, IPPROTO_TCP, backlog, listener, native_error);
}

enum bp_net_result bp_net_listen_udp(const char *endpoint,
                                     bp_socket *listener, int *native_error)
{
    return bind_ip(endpoint, IPPROTO_UDP, 0, listener, native_error);
}

enum bp_net_result bp_net_accept(bp_socket listener, struct sockaddr_storage *peer,
                                 bp_socket_length *peer_length, bp_socket *accepted,
                                 int *native_error)
{
    if (accepted == NULL) {
        return result(BP_NET_FAILED, NET_INVALID, native_error);
    }
    *accepted = BP_NET_INVALID_SOCKET;
    if (peer == NULL || peer_length == NULL) {
        return result(BP_NET_FAILED, NET_INVALID, native_error);
    }
    *peer_length = 0;
    memset(peer, 0, sizeof(*peer));

    for (;;) {
        bp_socket_length length = (bp_socket_length)sizeof(*peer);
        bp_socket socket = accept(listener, (struct sockaddr *)peer, &length);
        if (socket != BP_NET_INVALID_SOCKET) {
            enum bp_net_result status = prepare_socket(socket, native_error);
            if (status == BP_NET_OK) {
                *peer_length = length;
                *accepted = socket;
            } else {
                bp_net_close(socket);
            }
            return status;
        }
        int error = socket_error();
        if (error != NET_INTERRUPTED) {
            return result(would_block(error) ? BP_NET_AGAIN : BP_NET_FAILED, error, native_error);
        }
    }
}

int bp_net_valid_unix_path(const char *absolute_path)
{
    const size_t path_capacity = sizeof(((struct sockaddr_un *)0)->sun_path);
    if (absolute_path == NULL) {
        return 0;
    }
    size_t size = bounded_length(absolute_path, path_capacity);
#ifdef _WIN32
    /* C# создаёт мост в защищённом каталоге локального диска. */
    int absolute = size > 3 && ascii_alpha(absolute_path[0]) && absolute_path[1] == ':' &&
        (absolute_path[2] == '\\' || absolute_path[2] == '/');
#else
    int absolute = size > 1 && absolute_path[0] == '/';
#endif
    return absolute && size < path_capacity;
}

enum bp_net_result bp_net_connect_unix(const char *absolute_path, uint64_t deadline_ms,
                                       bp_socket *connected, int *native_error)
{
    if (connected == NULL) {
        return result(BP_NET_FAILED, NET_INVALID, native_error);
    }
    *connected = BP_NET_INVALID_SOCKET;
    if (!bp_net_valid_unix_path(absolute_path)) {
        return result(BP_NET_FAILED, NET_INVALID, native_error);
    }
    struct sockaddr_un address = {0};
    size_t size = strlen(absolute_path);
    address.sun_family = AF_UNIX;
    memcpy(address.sun_path, absolute_path, size + 1);
#if defined(__FreeBSD__) || defined(__APPLE__)
    size_t length = offsetof(struct sockaddr_un, sun_path) + size;
    address.sun_len = (unsigned char)length;
#elif defined(_WIN32)
    size_t length = sizeof(address);
#else
    size_t length = offsetof(struct sockaddr_un, sun_path) + size + 1;
#endif
    return connect_address((const struct sockaddr *)&address, (bp_socket_length)length, AF_UNIX, 0,
                           deadline_ms, connected, native_error);
}

enum bp_net_result bp_net_recv(bp_socket socket, void *buffer, size_t capacity,
                               size_t *received, int *native_error)
{
    if (received == NULL) {
        return result(BP_NET_FAILED, NET_INVALID, native_error);
    }
    *received = 0;
    if (buffer == NULL || capacity == 0) {
        return result(BP_NET_FAILED, NET_INVALID, native_error);
    }
    for (;;) {
#ifdef _WIN32
        int chunk = capacity > INT_MAX ? INT_MAX : (int)capacity;
#else
        size_t chunk = capacity > INT_MAX ? INT_MAX : capacity;
#endif
        bp_io_count count = recv(socket, (char *)buffer, chunk, 0);
        if (count >= 0) {
            *received = (size_t)count;
            return result(count != 0 ? BP_NET_OK : BP_NET_EOF, 0, native_error);
        }
        int error = socket_error();
        if (error != NET_INTERRUPTED) {
            return result(would_block(error) ? BP_NET_AGAIN : BP_NET_FAILED, error, native_error);
        }
    }
}

enum bp_net_result bp_net_send(bp_socket socket, const void *buffer, size_t length,
                               size_t *sent, int *native_error)
{
    if (sent == NULL) {
        return result(BP_NET_FAILED, NET_INVALID, native_error);
    }
    *sent = 0;
    if (buffer == NULL || length == 0) {
        return result(BP_NET_FAILED, NET_INVALID, native_error);
    }
    for (;;) {
#ifdef _WIN32
        int chunk = length > INT_MAX ? INT_MAX : (int)length;
        int flags = 0;
#else
        size_t chunk = length > INT_MAX ? INT_MAX : length;
        int flags = MSG_NOSIGNAL;
#endif
        bp_io_count count = send(socket, (const char *)buffer, chunk, flags);
        if (count > 0) {
            *sent = (size_t)count;
            return result(BP_NET_OK, 0, native_error);
        }
        if (count == 0) {
            return result(BP_NET_FAILED, NET_CLOSED, native_error);
        }
        int error = socket_error();
        if (error != NET_INTERRUPTED) {
            return result(would_block(error) ? BP_NET_AGAIN : BP_NET_FAILED, error, native_error);
        }
    }
}

enum bp_net_result bp_net_send_full(bp_socket socket, const void *buffer, size_t length,
                                    uint64_t deadline_ms, int *native_error)
{
    if (buffer == NULL && length > 0) {
        return result(BP_NET_FAILED, NET_INVALID, native_error);
    }
    const unsigned char *bytes = buffer;
    while (length > 0) {
        int timeout;
        enum bp_net_result status = time_left(deadline_ms, &timeout, native_error);
        if (status != BP_NET_OK) {
            return status;
        }
        size_t count;
        status = bp_net_send(socket, bytes, length, &count, native_error);
        if (status == BP_NET_AGAIN) {
            struct bp_net_watch watch = {socket, BP_NET_WRITE, 0};
            status = bp_net_wait(&watch, 1, deadline_ms, native_error);
        }
        if (status != BP_NET_OK) {
            return status;
        }
        bytes += count;
        length -= count;
    }
    return result(BP_NET_OK, 0, native_error);
}

enum bp_net_result bp_net_shutdown_write(bp_socket socket, int *native_error)
{
#ifdef _WIN32
    int direction = SD_SEND;
#else
    int direction = SHUT_WR;
#endif
    if (shutdown(socket, direction) != 0) {
        return result(BP_NET_FAILED, socket_error(), native_error);
    }
    return result(BP_NET_OK, 0, native_error);
}
