/* SPDX-License-Identifier: MIT */
#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#else
#ifdef __APPLE__
#define _DARWIN_C_SOURCE
#endif
#define _POSIX_C_SOURCE 200809L
#endif

#include "net-socket.h"
#include "peer-header.h"
#include "quic-stream.h"
#include "transport-identity.h"
#include "transport-quic.h"
#include "transport-tcp.h"

#include <limits.h>
#include <stdio.h>
#include <openssl/err.h>

#ifdef _WIN32
#include <io.h>
#include <process.h>
#include <windows.h>
#include <ws2tcpip.h>
typedef LONG quic_flag;
#else
#include <netinet/in.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>
typedef atomic_int quic_flag;
#endif

enum {
    BP_QUIC_MAX_PEERS = 32,
    BP_QUIC_STREAM_MS = 5000,
    BP_QUIC_BRIDGE_MS = 5000,
    BP_QUIC_DRAIN_MS = 5000,
    BP_QUIC_LISTENER_WAKE_MS = 100
};

struct quic_peer {
    SSL *connection;
    bp_socket udp;
    const char *bridge;
    quic_flag *stopping;
    quic_flag done;
    int active;
    int require_client_certificate;
};

struct quic_signal_state {
#ifdef _WIN32
    int installed;
#else
    struct sigaction old_int;
    struct sigaction old_term;
#endif
};

#ifdef _WIN32
static volatile LONG stop_signal;

static BOOL WINAPI on_quic_signal(DWORD event)
{
    if (event != CTRL_C_EVENT && event != CTRL_BREAK_EVENT)
        return FALSE;
    InterlockedExchange(&stop_signal, 1);
    return TRUE;
}
#else
static volatile sig_atomic_t stop_signal;

static void on_quic_signal(int signal_number)
{
    (void)signal_number;
    stop_signal = 1;
}
#endif

static void init_flag(quic_flag *flag)
{
#ifdef _WIN32
    *flag = 0;
#else
    atomic_init(flag, 0);
#endif
}

static void set_flag(quic_flag *flag)
{
#ifdef _WIN32
    (void)InterlockedExchange(flag, 1);
#else
    atomic_store_explicit(flag, 1, memory_order_release);
#endif
}

static int get_flag(quic_flag *flag)
{
#ifdef _WIN32
    return InterlockedCompareExchange(flag, 0, 0) != 0;
#else
    return atomic_load_explicit(flag, memory_order_acquire) != 0;
#endif
}

static int is_stopping(void *argument)
{
    return get_flag(argument);
}

static int interrupted(void)
{
#ifdef _WIN32
    return InterlockedCompareExchange(&stop_signal, 0, 0) != 0;
#else
    return stop_signal != 0;
#endif
}

static int install_quic_signals(struct quic_signal_state *state)
{
#ifdef _WIN32
    (void)InterlockedExchange(&stop_signal, 0);
    state->installed = SetConsoleCtrlHandler(on_quic_signal, TRUE) != 0;
#else
    struct sigaction action = {0};
    stop_signal = 0;
    action.sa_handler = on_quic_signal;
    if (sigemptyset(&action.sa_mask) != 0 ||
        sigaction(SIGINT, &action, &state->old_int) != 0)
        return 0;
    if (sigaction(SIGTERM, &action, &state->old_term) != 0) {
        (void)sigaction(SIGINT, &state->old_int, NULL);
        return 0;
    }
#endif
    return 1;
}

static void restore_quic_signals(const struct quic_signal_state *state)
{
#ifdef _WIN32
    if (state->installed)
        (void)SetConsoleCtrlHandler(on_quic_signal, FALSE);
#else
    (void)sigaction(SIGINT, &state->old_int, NULL);
    (void)sigaction(SIGTERM, &state->old_term, NULL);
#endif
}

static int poll_quic_object(SSL *object, uint64_t interest, uint64_t *events)
{
    SSL_POLL_ITEM item = {SSL_as_poll_descriptor(object), interest, 0};
    const struct timeval no_wait = {0, 0};
    if (SSL_poll(&item, 1U, sizeof(item), &no_wait, 0, NULL) != 1)
        return 0;
    *events = item.revents;
    return (item.revents & SSL_POLL_EVENT_F) == 0;
}

static int encode_quic_peer(SSL *connection, unsigned char header[BP_PEER_HEADER_SIZE])
{
    BIO_ADDR *address = BIO_ADDR_new();
    int ok = 0;
    if (address != NULL && SSL_get_peer_addr(connection, address)) {
        size_t length = 0;
        const int family = BIO_ADDR_family(address);
        /* BIO_ADDR несёт адрес этого QUIC-канала после Retry. UDP-сокет общий. */
        if (family == AF_INET) {
            struct sockaddr_in ip = {0};
            ip.sin_family = AF_INET;
#if defined(__FreeBSD__) || defined(__DragonFly__) || defined(__NetBSD__) || defined(__OpenBSD__) || defined(__APPLE__)
            ip.sin_len = (unsigned char)sizeof(ip);
#endif
            ok = BIO_ADDR_rawaddress(address, &ip.sin_addr, &length)
                && length == sizeof(ip.sin_addr)
                && bp_encode_peer_header(header, (const struct sockaddr *)&ip, (bp_socklen_t)sizeof(ip));
        } else if (family == AF_INET6) {
            struct sockaddr_in6 ip = {0};
            ip.sin6_family = AF_INET6;
#if defined(__FreeBSD__) || defined(__DragonFly__) || defined(__NetBSD__) || defined(__OpenBSD__) || defined(__APPLE__)
            ip.sin6_len = (unsigned char)sizeof(ip);
#endif
            ok = BIO_ADDR_rawaddress(address, &ip.sin6_addr, &length)
                && length == sizeof(ip.sin6_addr)
                && bp_encode_peer_header(header, (const struct sockaddr *)&ip, (bp_socklen_t)sizeof(ip));
        }
    }
    BIO_ADDR_free(address);
    return ok;
}

static SSL *take_quic_stream(struct quic_peer *peer)
{
    SSL *connection = peer->connection;
    const uint64_t deadline = bp_net_deadline_after(BP_QUIC_STREAM_MS);
    while (!get_flag(peer->stopping) && bp_net_now_ms() < deadline) {
        uint64_t events;
        if (!poll_quic_object(connection, SSL_POLL_EVENT_ISE, &events) ||
            (events & (SSL_POLL_EVENT_ISU | SSL_POLL_EVENT_EC)) != 0)
            break;
        if ((events & SSL_POLL_EVENT_ISB) != 0) {
            if (SSL_get_accept_stream_queue_len(connection) != 1U)
                break;
            SSL *stream = SSL_accept_stream(connection, SSL_ACCEPT_STREAM_NO_BLOCK | SSL_ACCEPT_STREAM_BIDI);
            if (stream == NULL)
                break;
            /* Политика отклоняет новые потоки, а проверка очереди ловит уже открытые. */
            if (SSL_set_incoming_stream_policy(connection, SSL_INCOMING_STREAM_POLICY_REJECT, 1) &&
                SSL_get_accept_stream_queue_len(connection) == 0U)
                return stream;
            SSL_free(stream);
            break;
        }
        if (bp_quic_wait(connection, peer->udp, BP_NET_INVALID_SOCKET, 0, deadline, 1, NULL) != BP_NET_OK)
            break;
    }
    return NULL;
}

static void close_quic_peer(struct quic_peer *peer, int clean)
{
    SSL *connection = peer->connection;
    if (clean) {
        /* Инициатор закрывает соединение после чтения FIN ответа.
         * До этого продолжаем отправку данных и FIN. */
        const uint64_t deadline = bp_net_deadline_after(BP_QUIC_DRAIN_MS);
        while (!get_flag(peer->stopping) && bp_net_now_ms() < deadline) {
            ERR_clear_error();
            const int closed = SSL_shutdown_ex(connection,
                SSL_SHUTDOWN_FLAG_WAIT_PEER | SSL_SHUTDOWN_FLAG_NO_BLOCK, NULL, 0);
            if (closed == 1)
                return;
            if (closed < 0) {
                const int error = SSL_get_error(connection, closed);
                if (error != SSL_ERROR_WANT_READ && error != SSL_ERROR_WANT_WRITE)
                    break;
            }
            if (bp_quic_wait(connection, peer->udp, BP_NET_INVALID_SOCKET, 0, deadline, 1, NULL) != BP_NET_OK)
                break;
        }
    }
    const SSL_SHUTDOWN_EX_ARGS reason = {1U, NULL};
    const int ignored = SSL_shutdown_ex(connection,
        SSL_SHUTDOWN_FLAG_NO_BLOCK | SSL_SHUTDOWN_FLAG_RAPID | SSL_SHUTDOWN_FLAG_NO_STREAM_FLUSH,
        &reason, sizeof(reason));
    (void)ignored;
}

#ifdef _WIN32
static unsigned int __stdcall serve_quic_peer(void *argument)
#else
static void *serve_quic_peer(void *argument)
#endif
{
    struct quic_peer *peer = argument;
    SSL *connection = peer->connection;
    SSL *stream = NULL;
    bp_socket local = BP_NET_INVALID_SOCKET;
    int clean = 0;
    unsigned char header[BP_PEER_HEADER_SIZE];

    /* Общая функция QUIC обслуживает и исходящие подключения. Здесь перед
     * передачей потока явно проверяем требование клиентского сертификата. */
    if (get_flag(peer->stopping) ||
        bp_quic_handshake(connection, peer->udp,
                          bp_net_deadline_after(BP_QUIC_HANDSHAKE_MS), 1, NULL) != BP_NET_OK ||
        (peer->require_client_certificate &&
         !bp_tls_check(connection, BP_TLS_QUIC, peer->require_client_certificate)))
        goto finished;
    stream = take_quic_stream(peer);
    if (stream == NULL || get_flag(peer->stopping) ||
        !encode_quic_peer(connection, header))
        goto finished;

    const uint64_t deadline = bp_net_deadline_after(BP_QUIC_BRIDGE_MS);
    if (bp_net_connect_unix(peer->bridge, deadline, &local, NULL) == BP_NET_OK &&
        bp_net_send_full(local, header, sizeof(header), deadline, NULL) == BP_NET_OK) {
        clean = bp_quic_relay(connection, stream, peer->udp, local, 1, is_stopping,
                              peer->stopping, NULL, NULL, NULL) == BP_NET_OK;
    }

finished:
    bp_net_close(local);
    close_quic_peer(peer, clean);
    SSL_free(stream);
    SSL_free(connection);
    /* После сигнала слот больше не используется, даже если поток ещё выходит. */
    set_flag(&peer->done);
#ifdef _WIN32
    return 0;
#else
    return NULL;
#endif
}

static int start_quic_peer(struct quic_peer *peer)
{
#ifdef _WIN32
    const uintptr_t thread = _beginthreadex(NULL, 0, serve_quic_peer, peer, 0, NULL);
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
        && pthread_create(&thread, &attributes, serve_quic_peer, peer) == 0;
    (void)pthread_attr_destroy(&attributes);
    return started;
#endif
}

static struct quic_peer *free_peer_slot(struct quic_peer peers[BP_QUIC_MAX_PEERS])
{
    struct quic_peer *available = NULL;
    for (size_t i = 0; i < BP_QUIC_MAX_PEERS; ++i) {
        if (peers[i].active && get_flag(&peers[i].done))
            peers[i].active = 0;
        if (!peers[i].active && available == NULL)
            available = &peers[i];
    }
    return available;
}

static int wait_quic_listener(SSL *listener, bp_socket udp, int *native_error)
{
    struct timeval timeout;
    int infinite;
    if (!SSL_get_event_timeout(listener, &timeout, &infinite))
        return 0;
    uint32_t interval = BP_QUIC_LISTENER_WAKE_MS;
    if (!infinite && timeout.tv_sec == 0) {
        const uint32_t milliseconds = ((uint32_t)timeout.tv_usec + 999U) / 1000U;
        if (milliseconds < interval)
            interval = milliseconds;
    }
    if (interval == 0)
        return 1;
    struct bp_net_watch watch = {udp, BP_NET_READ, 0};
    if (SSL_net_write_desired(listener))
        watch.interests |= BP_NET_WRITE;
    const enum bp_net_result status = bp_net_wait(&watch, 1U, bp_net_deadline_after(interval), native_error);
    return status == BP_NET_OK || status == BP_NET_UNAVAILABLE;
}

static void stop_quic_workers(struct quic_peer peers[BP_QUIC_MAX_PEERS], quic_flag *stopping)
{
    set_flag(stopping);
    for (size_t i = 0; i < BP_QUIC_MAX_PEERS; ++i) {
        while (peers[i].active && !get_flag(&peers[i].done)) {
#ifdef _WIN32
            Sleep(10);
#else
            const struct timespec pause = {0, 10000000L};
            (void)nanosleep(&pause, NULL);
#endif
        }
    }
}

static int accept_quic_peers(SSL *listener, bp_socket udp, const char *bridge,
                              int require_client_certificate, int *native_error)
{
    struct quic_peer peers[BP_QUIC_MAX_PEERS] = {0};
    quic_flag stopping;
    int ok = 1;
    init_flag(&stopping);
    while (!interrupted()) {
        struct quic_peer *peer = free_peer_slot(peers);
        uint64_t events;
        if (!poll_quic_object(listener, SSL_POLL_EVENT_IC | SSL_POLL_EVENT_EL, &events) ||
            (events & SSL_POLL_EVENT_EL) != 0) {
            ok = 0;
            break;
        }
        if (peer != NULL && (events & SSL_POLL_EVENT_IC) != 0) {
            SSL *connection = SSL_accept_connection(listener, SSL_ACCEPT_CONNECTION_NO_BLOCK);
            if (connection != NULL) {
                if (SSL_set_default_stream_mode(connection, SSL_DEFAULT_STREAM_MODE_NONE) &&
                    SSL_set_incoming_stream_policy(connection, SSL_INCOMING_STREAM_POLICY_ACCEPT, 0)) {
                    peer->connection = connection;
                    peer->udp = udp;
                    peer->bridge = bridge;
                    peer->stopping = &stopping;
                    peer->require_client_certificate = require_client_certificate;
                    init_flag(&peer->done);
                    if (start_quic_peer(peer)) {
                        peer->active = 1;
                        continue;
                    }
                }
                SSL_free(connection);
            }
        }
        if (!wait_quic_listener(listener, udp, native_error)) {
            ok = interrupted();
            break;
        }
    }
    /* В CCM каждый SSL-объект соединения остаётся за своим рабочим потоком. */
    stop_quic_workers(peers, &stopping);
    return ok;
}

int bp_serve_quic(const char *address, const char *bridge, const char *certificate_file)
{
    int require_client_certificate = 0;
    SSL_CTX *context = bp_carrier_server_ctx_new(BP_TLS_QUIC, &require_client_certificate);
    SSL *domain = NULL;
    SSL *listener = NULL;
    bp_socket udp = BP_NET_INVALID_SOCKET;
    struct quic_signal_state signals = {0};
    int native_error = 0;
    int ready_reported = 0;
    int signals_installed = 0;
    int ok = 0;
#ifdef _WIN32
    const int key_fd = _fileno(stdin);
#else
    const int key_fd = STDIN_FILENO;
#endif

    if (context == NULL || !bp_quic_enable_liveness(context) || !bp_net_valid_unix_path(bridge) ||
        !bp_load_carrier_identity(context, BP_TLS_QUIC, certificate_file, key_fd) ||
        bp_net_listen_udp(address, &udp, &native_error) != BP_NET_OK)
        goto finished;
#ifdef _WIN32
    /* Публичный API datagram BIO принимает int. Не сужаем Winsock handle молча. */
    if (udp > (bp_socket)INT_MAX)
        goto finished;
#endif

    domain = SSL_new_domain(context, SSL_DOMAIN_FLAG_MULTI_THREAD);
    if (domain == NULL)
        goto finished;
    /* Флаги 0 оставляют штатную проверку адреса и Retry OpenSSL. */
    listener = SSL_new_listener_from(domain, 0);
    if (listener == NULL || !SSL_set_fd(listener, (int)udp) ||
        !SSL_set_blocking_mode(listener, 0) ||
        !SSL_set_generic_value_uint(listener, SSL_VALUE_QUIC_MAX_PENDING_CONNS, BP_QUIC_MAX_PEERS) ||
        !SSL_set_feature_request_uint(listener, SSL_VALUE_QUIC_IDLE_TIMEOUT, BP_QUIC_IDLE_MS) ||
        !SSL_listen(listener))
        goto finished;

    signals_installed = install_quic_signals(&signals);
    if (signals_installed)
        ready_reported = bp_write_transport_status(BP_TRANSPORT_READY);
    if (ready_reported)
        ok = accept_quic_peers(listener, udp, bridge, require_client_certificate, &native_error);

finished:
    if (!ready_reported)
        (void)bp_write_transport_status(BP_TRANSPORT_REJECTED);
    if (!ok)
        fprintf(stderr, "BlockPost QUIC listener stopped (TLS error %lu, socket error %d)\n",
                ERR_peek_last_error(), native_error);
    if (signals_installed)
        restore_quic_signals(&signals);
    SSL_free(listener);
    SSL_free(domain);
    bp_net_close(udp);
    SSL_CTX_free(context);
    return ok;
}
