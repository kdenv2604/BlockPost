/* SPDX-License-Identifier: MIT */
#include "tls-stream.h"

#include <openssl/err.h>

void bp_tls_stream_init(struct bp_tls_stream *stream, SSL *ssl,
                        enum bp_tls_layer layer, int require_carrier_client_certificate)
{
    *stream = (struct bp_tls_stream) {
        .ssl = ssl,
        .layer = layer,
        .require_carrier_client_certificate = require_carrier_client_certificate,
        .failed = ssl == NULL || layer == BP_TLS_QUIC || SSL_is_quic(ssl) != 0
    };
}

static enum bp_stream_result fail_stream(struct bp_tls_stream *stream)
{
    stream->error = ERR_peek_last_error();
    stream->failed = 1;
    return BP_STREAM_FAILED;
}

static enum bp_stream_result ssl_result(struct bp_tls_stream *stream, int result)
{
    switch (SSL_get_error(stream->ssl, result)) {
    case SSL_ERROR_WANT_READ:
        return BP_STREAM_WANT_READ;
    case SSL_ERROR_WANT_WRITE:
        return BP_STREAM_WANT_WRITE;
    case SSL_ERROR_ZERO_RETURN:
        /* Признак EOF пригоден для управляющего канала только после close_notify. */
        if (stream->handshake_verified
            && (SSL_get_shutdown(stream->ssl) & SSL_RECEIVED_SHUTDOWN) != 0)
            return BP_STREAM_EOF;
        break;
    default:
        break;
    }

    return fail_stream(stream);
}

enum bp_stream_result bp_tls_stream_handshake(struct bp_tls_stream *stream)
{
    if (stream->failed)
        return BP_STREAM_FAILED;
    if (stream->handshake_verified)
        return BP_STREAM_OK;

    ERR_clear_error();
    const int result = SSL_do_handshake(stream->ssl);
    if (result != 1)
        return ssl_result(stream, result);
    if (bp_tls_check(stream->ssl, stream->layer,
                     stream->require_carrier_client_certificate) != 1)
        return fail_stream(stream);
    stream->handshake_verified = 1;
    return BP_STREAM_OK;
}

enum bp_stream_result bp_tls_stream_read(struct bp_tls_stream *stream,
                                         void *buffer, size_t capacity, size_t *received)
{
    *received = 0;
    if (!stream->handshake_verified || stream->failed || capacity == 0)
        return BP_STREAM_FAILED;

    ERR_clear_error();
    const int result = SSL_read_ex(stream->ssl, buffer, capacity, received);
    return result == 1 ? BP_STREAM_OK : ssl_result(stream, result);
}

enum bp_stream_result bp_tls_stream_write(struct bp_tls_stream *stream,
                                          const void *buffer, size_t length, size_t *sent)
{
    *sent = 0;
    if (!stream->handshake_verified || stream->failed || stream->write_closed || length == 0)
        return BP_STREAM_FAILED;

    ERR_clear_error();
    const int result = SSL_write_ex(stream->ssl, buffer, length, sent);
    return result == 1 ? BP_STREAM_OK : ssl_result(stream, result);
}

enum bp_stream_result bp_tls_stream_close_write(struct bp_tls_stream *stream)
{
    if (!stream->handshake_verified || stream->failed)
        return BP_STREAM_FAILED;
    if (stream->write_closed)
        return BP_STREAM_OK;

    ERR_clear_error();
    const int result = SSL_shutdown(stream->ssl);
    /* Для TLS с потоковым BIO возврат 0 означает отправленный close_notify.
     * WANT_WRITE при заполненном BIO возвращается с результатом -1. */
    if (result < 0)
        return ssl_result(stream, result);
    if (ERR_peek_last_error() != 0
        || (SSL_get_shutdown(stream->ssl) & SSL_SENT_SHUTDOWN) == 0)
        return fail_stream(stream);
    stream->write_closed = 1;
    return BP_STREAM_OK;
}
