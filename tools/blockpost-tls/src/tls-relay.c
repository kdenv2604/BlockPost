/* SPDX-License-Identifier: MIT */
#include "tls-relay.h"

#include <openssl/crypto.h>
#ifndef _WIN32
#include <errno.h>
#endif

enum { BP_RELAY_CHUNK = 16 * 1024, BP_RELAY_WIRE_CAPACITY = 32 * 1024 };

struct relay_buffer {
    unsigned char bytes[BP_RELAY_CHUNK];
    size_t offset;
    size_t length;
    int eof;
};

struct relay_state {
    struct relay_buffer to_tls;
    struct relay_buffer to_plain;
    enum bp_stream_result tls_read;
    enum bp_stream_result tls_write;
    enum bp_stream_result tls_close;
    int plain_write_closed;
};

enum bp_net_result bp_tls_relay_attach(struct bp_tls_relay *relay,
                                      struct bp_tls_stream *stream, bp_socket tls_socket,
                                      int *native_error)
{
    if (native_error != NULL)
        *native_error = 0;
    *relay = (struct bp_tls_relay) { .socket = tls_socket };
    if (stream == NULL || stream->ssl == NULL || stream->failed || stream->handshake_verified
        || SSL_get_rbio(stream->ssl) != NULL || SSL_get_wbio(stream->ssl) != NULL
        || tls_socket == BP_NET_INVALID_SOCKET)
        return BP_NET_FAILED;
    if (bp_net_set_nonblocking(tls_socket, native_error) != BP_NET_OK)
        return BP_NET_FAILED;

    BIO *inside = NULL;
    if (BIO_new_bio_pair(&inside, BP_RELAY_WIRE_CAPACITY,
                         &relay->wire, BP_RELAY_WIRE_CAPACITY) != 1)
        return BP_NET_FAILED;

    /* BIO отделяет сокет от SSL: даже с незавершённой SSL_write можно
     * принимать и отправлять шифротекст, не вызывая другую операцию SSL. */
    SSL_set_bio(stream->ssl, inside, inside);
    SSL_set_mode(stream->ssl, SSL_MODE_AUTO_RETRY);
    relay->stream = stream;
    return BP_NET_OK;
}

static int send_wire(struct bp_tls_relay *relay, int *progress, int *native_error)
{
    if (BIO_ctrl_pending(relay->wire) == 0)
        return 1;

    char *bytes = NULL;
    const int available = BIO_nread0(relay->wire, &bytes);
    if (available <= 0)
        return 0;
    size_t sent = 0;
    const enum bp_net_result result = bp_net_send(relay->socket, bytes,
                                                 (size_t)available, &sent, native_error);
    if (result == BP_NET_AGAIN) {
        if (native_error != NULL)
            *native_error = 0;
        return 1;
    }
    if (result != BP_NET_OK || sent == 0 || sent > (size_t)available
        || BIO_nread(relay->wire, &bytes, (int)sent) != (int)sent)
        return 0;
    *progress = 1;
    return 1;
}

static int receive_wire(struct bp_tls_relay *relay, int *progress, int *native_error)
{
    if (relay->transport_eof || BIO_ctrl_get_write_guarantee(relay->wire) == 0)
        return 1;

    char *bytes = NULL;
    const int capacity = BIO_nwrite0(relay->wire, &bytes);
    if (capacity <= 0)
        return 0;
    size_t received = 0;
    const enum bp_net_result result = bp_net_recv(relay->socket, bytes,
                                                 (size_t)capacity, &received, native_error);
    if (result == BP_NET_AGAIN) {
        if (native_error != NULL)
            *native_error = 0;
        return 1;
    }
    if (result == BP_NET_EOF) {
        if (BIO_shutdown_wr(relay->wire) != 1)
            return 0;
        relay->transport_eof = 1;
    } else {
        if (result != BP_NET_OK || received == 0 || received > (size_t)capacity
            || BIO_nwrite(relay->wire, &bytes, (int)received) != (int)received)
            return 0;
        relay->received_peer_bytes = 1;
    }
    *progress = 1;
    return 1;
}

static enum bp_net_result wait_for_io(struct bp_tls_relay *relay, bp_socket plain_socket,
                                      unsigned plain_interests, uint64_t deadline_ms,
                                      int *native_error)
{
    unsigned wire_interests = 0;
    if (!relay->transport_eof && BIO_ctrl_get_write_guarantee(relay->wire) > 0)
        wire_interests |= BP_NET_READ;
    if (BIO_ctrl_pending(relay->wire) > 0)
        wire_interests |= BP_NET_WRITE;

    struct bp_net_watch watches[2];
    size_t count = 0;
    if (wire_interests != 0)
        watches[count++] = (struct bp_net_watch) { relay->socket, wire_interests, 0 };
    if (plain_interests != 0)
        watches[count++] = (struct bp_net_watch) { plain_socket, plain_interests, 0 };
    if (count == 0)
        return BP_NET_FAILED;
    return bp_net_wait(watches, count, deadline_ms, native_error);
}

enum bp_net_result bp_tls_relay_handshake(struct bp_tls_relay *relay, uint64_t deadline_ms,
                                         int *native_error)
{
    if (native_error != NULL)
        *native_error = 0;
    if (relay->stream == NULL || deadline_ms == UINT64_MAX)
        return BP_NET_FAILED;

    while (bp_net_now_ms() < deadline_ms) {
        int progress = 0;
        if (!send_wire(relay, &progress, native_error)
            || !receive_wire(relay, &progress, native_error) || relay->transport_eof)
            return BP_NET_FAILED;

        const enum bp_stream_result handshake = bp_tls_stream_handshake(relay->stream);
        if (handshake == BP_STREAM_FAILED || handshake == BP_STREAM_EOF)
            return BP_NET_FAILED;
        /* Перед возвратом передаём сокету в том числе последний TLS Finished. */
        if (handshake == BP_STREAM_OK && BIO_ctrl_pending(relay->wire) == 0)
            return bp_net_now_ms() < deadline_ms ? BP_NET_OK : BP_NET_FAILED;
        if (progress)
            continue;

        const enum bp_net_result readiness = wait_for_io(relay, BP_NET_INVALID_SOCKET, 0,
                                                         deadline_ms, native_error);
        if (readiness == BP_NET_UNAVAILABLE)
            break;
        if (readiness != BP_NET_OK)
            return BP_NET_FAILED;
    }
    return relay->received_peer_bytes ? BP_NET_FAILED : BP_NET_UNAVAILABLE;
}

static enum bp_net_result wait_for_tls_io(struct bp_tls_relay *relay, uint64_t deadline_ms,
                                          int *native_error)
{
    if (relay->transport_eof && BIO_ctrl_pending(relay->wire) == 0)
        return BP_NET_FAILED;
    return wait_for_io(relay, BP_NET_INVALID_SOCKET, 0, deadline_ms, native_error);
}

enum bp_net_result bp_tls_relay_read_some(struct bp_tls_relay *relay, void *buffer,
                                          size_t capacity, size_t *received,
                                          uint64_t deadline_ms, int *native_error)
{
    if (received != NULL)
        *received = 0;
    if (relay == NULL || relay->stream == NULL || !relay->stream->handshake_verified
        || buffer == NULL || capacity == 0 || received == NULL || deadline_ms == UINT64_MAX)
        return BP_NET_FAILED;
    while (bp_net_now_ms() < deadline_ms) {
        int progress = 0;
        if (!send_wire(relay, &progress, native_error)
            || !receive_wire(relay, &progress, native_error))
            return BP_NET_FAILED;
        const enum bp_stream_result result = bp_tls_stream_read(relay->stream, buffer,
                                                                 capacity, received);
        if (result == BP_STREAM_OK) {
            if (!send_wire(relay, &progress, native_error) || *received == 0)
                return BP_NET_FAILED;
            return BP_NET_OK;
        }
        if (result == BP_STREAM_EOF)
            return BP_NET_EOF;
        if (result != BP_STREAM_WANT_READ && result != BP_STREAM_WANT_WRITE)
            return BP_NET_FAILED;
        if (progress)
            continue;
        if (wait_for_tls_io(relay, deadline_ms, native_error) != BP_NET_OK)
            return BP_NET_FAILED;
    }
    return BP_NET_FAILED;
}

enum bp_net_result bp_tls_relay_write_all(struct bp_tls_relay *relay, const void *buffer,
                                          size_t length, uint64_t deadline_ms,
                                          int *native_error)
{
    if (relay == NULL || relay->stream == NULL || !relay->stream->handshake_verified
        || (buffer == NULL && length != 0) || deadline_ms == UINT64_MAX)
        return BP_NET_FAILED;
    const unsigned char *bytes = buffer;
    size_t offset = 0;
    while ((offset < length || BIO_ctrl_pending(relay->wire) != 0)
           && bp_net_now_ms() < deadline_ms) {
        int progress = 0;
        if (!send_wire(relay, &progress, native_error)
            || !receive_wire(relay, &progress, native_error))
            return BP_NET_FAILED;
        if (offset < length) {
            const size_t count = length - offset > 16U * 1024U ? 16U * 1024U : length - offset;
            size_t sent = 0;
            const enum bp_stream_result result = bp_tls_stream_write(relay->stream,
                                                                      bytes + offset, count, &sent);
            if (result == BP_STREAM_OK) {
                if (sent == 0 || sent > count)
                    return BP_NET_FAILED;
                offset += sent;
                progress = 1;
                if (!send_wire(relay, &progress, native_error))
                    return BP_NET_FAILED;
            } else if (result != BP_STREAM_WANT_READ && result != BP_STREAM_WANT_WRITE) {
                return BP_NET_FAILED;
            }
        }
        if (!progress && wait_for_tls_io(relay, deadline_ms, native_error) != BP_NET_OK)
            return BP_NET_FAILED;
    }
    return offset == length && BIO_ctrl_pending(relay->wire) == 0
        ? BP_NET_OK : BP_NET_FAILED;
}

enum bp_net_result bp_tls_relay_close_write(struct bp_tls_relay *relay,
                                            uint64_t deadline_ms, int *native_error)
{
    if (relay == NULL || relay->stream == NULL || !relay->stream->handshake_verified
        || deadline_ms == UINT64_MAX)
        return BP_NET_FAILED;
    while (bp_net_now_ms() < deadline_ms) {
        int progress = 0;
        if (!send_wire(relay, &progress, native_error)
            || !receive_wire(relay, &progress, native_error))
            return BP_NET_FAILED;
        const enum bp_stream_result result = bp_tls_stream_close_write(relay->stream);
        if (result == BP_STREAM_OK) {
            if (!send_wire(relay, &progress, native_error))
                return BP_NET_FAILED;
            if (BIO_ctrl_pending(relay->wire) == 0)
                return BP_NET_OK;
        } else if (result != BP_STREAM_WANT_READ && result != BP_STREAM_WANT_WRITE) {
            return BP_NET_FAILED;
        }
        if (!progress && wait_for_tls_io(relay, deadline_ms, native_error) != BP_NET_OK)
            return BP_NET_FAILED;
    }
    return BP_NET_FAILED;
}

static int send_plain(bp_socket plain_socket, struct relay_buffer *buffer,
                      int *progress, int *native_error)
{
    if (buffer->length == 0)
        return 1;
    size_t sent = 0;
    const enum bp_net_result result = bp_net_send(plain_socket, buffer->bytes + buffer->offset,
                                                 buffer->length, &sent, native_error);
    if (result == BP_NET_AGAIN) {
        if (native_error != NULL)
            *native_error = 0;
        return 1;
    }
    if (result != BP_NET_OK || sent == 0 || sent > buffer->length)
        return 0;
    buffer->offset += sent;
    buffer->length -= sent;
    *progress = 1;
    return 1;
}

int bp_relay_shutdown_output(bp_socket socket, int input_eof, int *native_error)
{
    int shutdown_error = 0;
    if (bp_net_shutdown_write(socket, &shutdown_error) == BP_NET_OK)
        return 1;

    /* FreeBSD reports ENOTCONN when the local bridge peer has already closed
     * its whole Unix socket after sending EOF. In that case the output side is
     * already gone; accept only this redundant shutdown after observed EOF. */
#ifdef _WIN32
    const int peer_already_closed = shutdown_error == WSAENOTCONN;
#else
    const int peer_already_closed = shutdown_error == ENOTCONN;
#endif
    if (!input_eof || !peer_already_closed) {
        if (native_error != NULL)
            *native_error = shutdown_error;
        return 0;
    }
    if (native_error != NULL)
        *native_error = 0;
    return 1;
}

static int receive_plain(bp_socket plain_socket, struct relay_buffer *buffer,
                         int *progress, int *native_error)
{
    if (buffer->length != 0 || buffer->eof)
        return 1;
    size_t received = 0;
    const enum bp_net_result result = bp_net_recv(plain_socket, buffer->bytes,
                                                 sizeof(buffer->bytes), &received, native_error);
    if (result == BP_NET_AGAIN) {
        if (native_error != NULL)
            *native_error = 0;
        return 1;
    }
    if (result == BP_NET_EOF) {
        buffer->eof = 1;
    } else {
        if (result != BP_NET_OK || received == 0 || received > sizeof(buffer->bytes))
            return 0;
        buffer->offset = 0;
        buffer->length = received;
    }
    *progress = 1;
    return 1;
}

static int send_tls(struct bp_tls_stream *stream, struct relay_state *state, int *progress)
{
    struct relay_buffer *buffer = &state->to_tls;
    size_t sent = 0;
    state->tls_write = bp_tls_stream_write(stream, buffer->bytes + buffer->offset,
                                           buffer->length, &sent);
    switch (state->tls_write) {
    case BP_STREAM_OK:
        if (sent == 0 || sent > buffer->length)
            return 0;
        buffer->offset += sent;
        buffer->length -= sent;
        *progress = 1;
        return 1;
    case BP_STREAM_WANT_READ:
    case BP_STREAM_WANT_WRITE:
        /* Пока идёт повтор SSL_write, receive_plain не трогает эти байты,
         * а смещение и длина остаются такими же, как при первом вызове. */
        return 1;
    default:
        return 0;
    }
}

static int receive_tls(struct bp_tls_stream *stream, struct relay_state *state, int *progress)
{
    struct relay_buffer *buffer = &state->to_plain;
    size_t received = 0;
    state->tls_read = bp_tls_stream_read(stream, buffer->bytes,
                                        sizeof(buffer->bytes), &received);
    switch (state->tls_read) {
    case BP_STREAM_OK:
        if (received == 0 || received > sizeof(buffer->bytes))
            return 0;
        buffer->offset = 0;
        buffer->length = received;
        break;
    case BP_STREAM_EOF:
        buffer->eof = 1;
        break;
    case BP_STREAM_WANT_READ:
    case BP_STREAM_WANT_WRITE:
        return 1;
    default:
        return 0;
    }
    *progress = 1;
    return 1;
}

static int pump_tls(struct bp_tls_relay *relay, struct relay_state *state, int *progress)
{
    struct bp_tls_stream *stream = relay->stream;
    if (state->tls_read == BP_STREAM_WANT_WRITE) {
        if (!receive_tls(stream, state, progress))
            return 0;
        if (state->tls_read == BP_STREAM_WANT_WRITE)
            return 1;
    }

    /* Начинаем новую запись при пустом выходном BIO. Тогда целая запись TLS
     * помещается даже при заполненном TCP send buffer, и чтение продолжается. */
    const int wire_empty = BIO_ctrl_pending(relay->wire) == 0;
    if (state->to_tls.length != 0 && (state->tls_write != BP_STREAM_OK || wire_empty)) {
        if (!send_tls(stream, state, progress))
            return 0;
        if (state->tls_write == BP_STREAM_WANT_WRITE)
            return 1;
    } else if (state->to_tls.eof && !stream->write_closed
               && (state->tls_close != BP_STREAM_OK || wire_empty)) {
        state->tls_close = bp_tls_stream_close_write(stream);
        if (state->tls_close != BP_STREAM_OK)
            return state->tls_close == BP_STREAM_WANT_READ
                || state->tls_close == BP_STREAM_WANT_WRITE;
        *progress = 1;
    }

    if (!state->to_plain.eof && state->to_plain.length == 0)
        return receive_tls(stream, state, progress);
    return 1;
}

enum bp_net_result bp_tls_relay_run_with_output(struct bp_tls_relay *relay,
                                               bp_socket plain_socket,
                                               int (*close_output)(void *),
                                               void *output_context, int *native_error)
{
    if (native_error != NULL)
        *native_error = 0;
    if (relay->stream == NULL || !relay->stream->handshake_verified || relay->stream->failed
        || plain_socket == BP_NET_INVALID_SOCKET || plain_socket == relay->socket
        || bp_net_set_nonblocking(plain_socket, native_error) != BP_NET_OK)
        return BP_NET_FAILED;

    struct relay_state state = { 0 };
    enum bp_net_result result = BP_NET_FAILED;
    for (;;) {
        int progress = 0;
        if (!send_wire(relay, &progress, native_error)
            || !receive_wire(relay, &progress, native_error)
            || !send_plain(plain_socket, &state.to_plain, &progress, native_error)
            || !receive_plain(plain_socket, &state.to_tls, &progress, native_error)
            || !pump_tls(relay, &state, &progress))
            break;

        if (state.to_plain.eof && !state.plain_write_closed) {
            /* EOF у обычного сокета означает проверенный close_notify.
             * Обратное направление живёт до собственного завершения. */
            const int closed = close_output != NULL
                ? close_output(output_context) == 1
                : bp_relay_shutdown_output(plain_socket, state.to_tls.eof, native_error);
            if (!closed)
                break;
            state.plain_write_closed = 1;
            progress = 1;
        }
        if (state.plain_write_closed && relay->stream->write_closed
            && BIO_ctrl_pending(relay->wire) == 0) {
            result = BP_NET_OK;
            break;
        }
        if (progress)
            continue;

        unsigned interests = 0;
        if (!state.to_tls.eof && state.to_tls.length == 0)
            interests |= BP_NET_READ;
        if (state.to_plain.length != 0)
            interests |= BP_NET_WRITE;
        if (wait_for_io(relay, plain_socket, interests, UINT64_MAX, native_error) != BP_NET_OK)
            break;
    }
    OPENSSL_cleanse(&state, sizeof(state));
    return result;
}

enum bp_net_result bp_tls_relay_run(struct bp_tls_relay *relay, bp_socket plain_socket,
                                   int *native_error)
{
    return bp_tls_relay_run_with_output(relay, plain_socket, NULL, NULL, native_error);
}

void bp_tls_relay_cleanup(struct bp_tls_relay *relay)
{
    BIO_free(relay->wire);
    *relay = (struct bp_tls_relay) { .socket = BP_NET_INVALID_SOCKET };
}
