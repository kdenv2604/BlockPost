/* SPDX-License-Identifier: MIT */
#include "quic-stream.h"
#include "tls-relay.h"

#include <errno.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#ifndef _WIN32
#include <sys/time.h>
#endif

enum {
    BP_QUIC_BUFFER_SIZE = 16384,
    BP_QUIC_SHARED_POLL_MS = 50,
    BP_QUIC_SILENCE_MS = 8500
};

struct quic_liveness {
    CRYPTO_RWLOCK *lock;
    uint64_t last_frame_ms;
};

static int liveness_index = -1;

static void free_liveness(void *parent, void *value, CRYPTO_EX_DATA *data,
                          int index, long argument, void *pointer)
{
    (void)parent;
    (void)data;
    (void)index;
    (void)argument;
    (void)pointer;
    struct quic_liveness *liveness = value;
    if (liveness != NULL) {
        CRYPTO_THREAD_lock_free(liveness->lock);
        OPENSSL_free(liveness);
    }
}

static void new_liveness(void *parent, void *value, CRYPTO_EX_DATA *data,
                         int index, long argument, void *pointer)
{
    (void)value;
    struct quic_liveness *liveness = OPENSSL_zalloc(sizeof(*liveness));
    if (liveness == NULL)
        return;
    liveness->lock = CRYPTO_THREAD_lock_new();
    if (liveness->lock == NULL || !CRYPTO_set_ex_data(data, index, liveness))
        free_liveness(parent, liveness, data, index, argument, pointer);
}

static void observe_quic_frame(int sent, int version, int type, const void *bytes,
                               size_t length, SSL *connection, void *argument)
{
    (void)version;
    (void)bytes;
    (void)length;
    (void)argument;
    // OpenSSL вызывает этот callback после проверки кадра. Сырые UDP-датаграммы
    // и исходящие ретрансляции не продлевают жизнь туннеля.
    if (sent || (type != SSL3_RT_QUIC_FRAME_FULL && type != SSL3_RT_QUIC_FRAME_HEADER))
        return;
    struct quic_liveness *liveness = SSL_get_ex_data(connection, liveness_index);
    const uint64_t now = bp_net_now_ms();
    if (liveness != NULL && now != UINT64_MAX)
        (void)CRYPTO_atomic_store(&liveness->last_frame_ms, now, liveness->lock);
}

static void observe_quic_handshake(const SSL *connection, int event, int result)
{
    (void)result;
    // В OpenSSL 4.1.1 входящий QUIC-канал не наследует callback кадров из SSL_CTX.
    // Регистрируем его на соединении из callback рукопожатия под блокировкой OpenSSL.
    if ((event & SSL_CB_HANDSHAKE_DONE) != 0 && SSL_is_quic(connection))
        SSL_set_msg_callback((SSL *)connection, observe_quic_frame);
}

int bp_quic_enable_liveness(SSL_CTX *context)
{
    // Регистрируем состояние до создания SSL и запуска потоков слушателя.
    // Состояние живёт столько же, сколько соответствующий объект SSL.
    if (liveness_index < 0)
        liveness_index = SSL_get_ex_new_index(0, NULL, new_liveness, NULL, free_liveness);
    if (liveness_index < 0)
        return 0;
    SSL_CTX_set_info_callback(context, observe_quic_handshake);
    return 1;
}

static uint64_t silence_deadline(struct quic_liveness *liveness)
{
    uint64_t last_frame = 0;
    if (!CRYPTO_atomic_load(&liveness->last_frame_ms, &last_frame, liveness->lock)
        || last_frame == 0 || last_frame >= UINT64_MAX - BP_QUIC_SILENCE_MS)
        return 0;
    return last_frame + BP_QUIC_SILENCE_MS;
}

struct quic_buffer {
    unsigned char bytes[BP_QUIC_BUFFER_SIZE];
    size_t offset;
    size_t length;
    int eof;
};

static int interruptible(int ssl_error)
{
    return ssl_error == SSL_ERROR_WANT_READ || ssl_error == SSL_ERROR_WANT_WRITE;
}

static void clear_socket_error(void)
{
#ifdef _WIN32
    WSASetLastError(0);
#else
    errno = 0;
#endif
}

static int last_socket_error(void)
{
#ifdef _WIN32
    return WSAGetLastError();
#else
    return errno;
#endif
}

static int dial_unavailable(int error)
{
#ifdef _WIN32
    /* Winsock reports the ICMP port refusal on a connected UDP socket as RESET. */
    return error == WSAECONNREFUSED || error == WSAECONNRESET || error == WSAETIMEDOUT
        || error == WSAEHOSTUNREACH || error == WSAENETUNREACH;
#else
    return error == ECONNREFUSED || error == ETIMEDOUT
        || error == EHOSTUNREACH || error == ENETUNREACH;
#endif
}

static uint64_t event_deadline(uint64_t now, const struct timeval *timer)
{
    const uint64_t seconds = (uint64_t)timer->tv_sec;
    const uint64_t millis = ((uint64_t)timer->tv_usec + UINT64_C(999)) / UINT64_C(1000);
    if (now > UINT64_MAX - millis || seconds > (UINT64_MAX - now - millis) / UINT64_C(1000))
        return UINT64_MAX;
    return now + seconds * UINT64_C(1000) + millis;
}

enum bp_net_result bp_quic_wait(SSL *connection, bp_socket udp, bp_socket local,
                                unsigned local_events, uint64_t deadline, int shared_udp,
                                int *native_error)
{
    const uint64_t now = bp_net_now_ms();
    struct timeval timer = {0, 0};
    int infinite = 0;

    if (now == UINT64_MAX || SSL_get_event_timeout(connection, &timer, &infinite) != 1
        || (!infinite && (timer.tv_sec < 0 || timer.tv_usec < 0 || timer.tv_usec >= 1000000)))
        return BP_NET_FAILED;
    if (deadline != BP_NET_WAIT_FOREVER && now >= deadline)
        return SSL_handle_events(connection) == 1 ? BP_NET_UNAVAILABLE : BP_NET_FAILED;

    uint64_t wake = infinite ? deadline : event_deadline(now, &timer);
    if (wake > deadline)
        wake = deadline;

    /* Соседний worker может обработать UDP раньше, чем poll увидит пакет.
     * Ограничиваем ожидание, чтобы проверить готовность своего QUIC-потока. */
    if (shared_udp) {
        const uint64_t check = bp_net_deadline_after(BP_QUIC_SHARED_POLL_MS);
        if (wake > check)
            wake = check;
    }

    if (wake > now) {
        const unsigned read_or_write = BP_NET_READ
            | (SSL_net_write_desired(connection) ? BP_NET_WRITE : 0U);
        struct bp_net_watch watches[2] = {
            {udp, read_or_write, 0},
            {local, local_events, 0}
        };
        const enum bp_net_result waited =
            bp_net_wait(watches, local_events != 0 ? 2U : 1U, wake, native_error);
        if (waited != BP_NET_OK && waited != BP_NET_UNAVAILABLE)
            return waited;
    }

    /* Даже при одновременном истечении дедлайна сначала обработаем
     * готовый TLS alert. Он должен остановить подбор транспорта. */
    if (SSL_handle_events(connection) != 1)
        return BP_NET_FAILED;
    if (deadline != BP_NET_WAIT_FOREVER && bp_net_now_ms() >= deadline)
        return BP_NET_UNAVAILABLE;
    if (native_error != NULL)
        *native_error = 0;
    return BP_NET_OK;
}

enum bp_net_result bp_quic_handshake(SSL *connection, bp_socket udp,
                                     uint64_t deadline, int shared_udp, int *native_error)
{
    int expired = 0;
    for (;;) {
        if (SSL_is_init_finished(connection))
            break;
        ERR_clear_error();
        clear_socket_error();
        const int handshake = SSL_do_handshake(connection);
        if (handshake == 1)
            break;
        const int socket_error = last_socket_error();
        const int ssl_error = SSL_get_error(connection, handshake);
        if (!interruptible(ssl_error)) {
            if (ssl_error == SSL_ERROR_SYSCALL && dial_unavailable(socket_error)) {
                if (native_error != NULL)
                    *native_error = socket_error;
                return BP_NET_UNAVAILABLE;
            }
            return BP_NET_FAILED;
        }
        if (expired)
            return BP_NET_UNAVAILABLE;
        const enum bp_net_result waited = bp_quic_wait(connection, udp, BP_NET_INVALID_SOCKET,
                                                       0, deadline, shared_udp, native_error);
        if (waited != BP_NET_OK && waited != BP_NET_UNAVAILABLE)
            return waited;
        expired = waited == BP_NET_UNAVAILABLE;
    }
    if (!bp_tls_check(connection, BP_TLS_QUIC, 0))
        return BP_NET_FAILED;
    return expired ? BP_NET_UNAVAILABLE : BP_NET_OK;
}

static int push_local(bp_socket local, struct quic_buffer *buffer,
                       int *progress, int *native_error)
{
    if (buffer->length == 0)
        return 1;
    size_t sent = 0;
    const enum bp_net_result state = bp_net_send(local, buffer->bytes + buffer->offset,
                                                buffer->length, &sent, native_error);
    if (state == BP_NET_AGAIN)
        return 1;
    if (state != BP_NET_OK || sent == 0 || sent > buffer->length)
        return 0;
    buffer->offset += sent;
    buffer->length -= sent;
    *progress = 1;
    return 1;
}

static int pull_local(bp_socket local, struct quic_buffer *buffer,
                       int *progress, int *native_error)
{
    if (buffer->length != 0 || buffer->eof)
        return 1;
    const enum bp_net_result state = bp_net_recv(local, buffer->bytes, sizeof(buffer->bytes),
                                                &buffer->length, native_error);
    if (state == BP_NET_AGAIN)
        return 1;
    if (state != BP_NET_OK && state != BP_NET_EOF)
        return 0;
    buffer->offset = 0;
    buffer->eof = state == BP_NET_EOF;
    if (buffer->eof || buffer->length != 0)
        *progress = 1;
    return 1;
}

static int push_stream(SSL *stream, struct quic_buffer *buffer, int *progress)
{
    if (buffer->length == 0)
        return 1;
    size_t written = 0;
    ERR_clear_error();
    const int ok = SSL_write_ex(stream, buffer->bytes + buffer->offset, buffer->length, &written);
    if (ok != 1)
        return interruptible(SSL_get_error(stream, ok));
    if (written == 0 || written > buffer->length)
        return 0;
    buffer->offset += written;
    buffer->length -= written;
    *progress = 1;
    return 1;
}

static int pull_stream(SSL *stream, struct quic_buffer *buffer, int *progress)
{
    if (buffer->length != 0 || buffer->eof)
        return 1;
    ERR_clear_error();
    size_t read = 0;
    const int ok = SSL_read_ex(stream, buffer->bytes, sizeof(buffer->bytes), &read);
    if (ok != 1) {
        const int error = SSL_get_error(stream, ok);
        if (interruptible(error))
            return 1;
        /* QUIC FIN подтверждает EOF только после вычитки всей очереди.
         * RESET и разрыв соединения не заменяют FIN. */
        if (error != SSL_ERROR_ZERO_RETURN
            || SSL_get_stream_read_state(stream) != SSL_STREAM_STATE_FINISHED)
            return 0;
        buffer->eof = 1;
    } else {
        if (read == 0 || read > sizeof(buffer->bytes))
            return 0;
        buffer->length = read;
    }
    buffer->offset = 0;
    *progress = 1;
    return 1;
}

enum bp_net_result bp_quic_finish_connection(SSL *connection, bp_socket udp, int *native_error)
{
    const uint64_t deadline = bp_net_deadline_after(BP_QUIC_HANDSHAKE_MS);
    for (;;) {
        ERR_clear_error();
        const int closed = SSL_shutdown(connection);
        if (closed == 1)
            return BP_NET_OK;
        if (closed < 0 && !interruptible(SSL_get_error(connection, closed)))
            return BP_NET_FAILED;
        if (bp_quic_wait(connection, udp, BP_NET_INVALID_SOCKET, 0, deadline, 0,
                         native_error) != BP_NET_OK)
            return BP_NET_FAILED;
    }
}

enum bp_net_result bp_quic_relay(SSL *connection, SSL *stream, bp_socket udp, bp_socket local,
                                 int shared_udp, int (*is_stopping)(void *), void *stop_context,
                                 int (*close_output)(void *), void *output_context,
                                 int *native_error)
{
    struct quic_liveness *liveness = SSL_get_ex_data(connection, liveness_index);
    const uint64_t started = bp_net_now_ms();
    // Успешное рукопожатие подтверждает живого соседа до первого кадра relay.
    if (liveness == NULL || started == UINT64_MAX
        || !CRYPTO_atomic_store(&liveness->last_frame_ms, started, liveness->lock))
        return BP_NET_FAILED;
    struct quic_buffer outgoing = {0};
    struct quic_buffer incoming = {0};
    int output_closed = 0;
    int stream_concluded = 0;
    enum bp_net_result state = BP_NET_FAILED;

    for (;;) {
        if (is_stopping != NULL && is_stopping(stop_context))
            break;
        const uint64_t deadline = silence_deadline(liveness);
        if (bp_net_now_ms() >= deadline)
            break;
        int progress = 0;
        if (!push_local(local, &incoming, &progress, native_error)
            || !pull_local(local, &outgoing, &progress, native_error)
            || !push_stream(stream, &outgoing, &progress)
            || !pull_stream(stream, &incoming, &progress))
            break;
        if (outgoing.eof && outgoing.length == 0 && !stream_concluded) {
            if (SSL_stream_conclude(stream, 0) != 1)
                break;
            stream_concluded = 1;
            progress = 1;
        }
        if (incoming.eof && incoming.length == 0 && !output_closed) {
            const int closed = close_output != NULL ? close_output(output_context)
                : bp_relay_shutdown_output(local, outgoing.eof, native_error);
            if (closed != 1)
                break;
            output_closed = 1;
            progress = 1;
        }
        if (output_closed && stream_concluded) {
            state = BP_NET_OK;
            break;
        }
        if (progress)
            continue;
        unsigned interests = 0;
        if (!outgoing.eof && outgoing.length == 0)
            interests |= BP_NET_READ;
        if (incoming.length != 0)
            interests |= BP_NET_WRITE;
        // Штатный PING следует из idle timeout в 9 с. Здесь отсчёт ведётся только
        // от входящего кадра и оставляет полсекунды на закрытие локального транспорта.
        const enum bp_net_result waited = bp_quic_wait(connection, udp, local, interests, deadline,
                                                      shared_udp, native_error);
        if (waited != BP_NET_OK && (waited != BP_NET_UNAVAILABLE
            || bp_net_now_ms() >= silence_deadline(liveness)))
            break;
    }
    OPENSSL_cleanse(&outgoing, sizeof(outgoing));
    OPENSSL_cleanse(&incoming, sizeof(incoming));
    return state;
}
