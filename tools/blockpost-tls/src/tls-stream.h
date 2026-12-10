/* SPDX-License-Identifier: MIT */
#ifndef BLOCKPOST_TLS_STREAM_H
#define BLOCKPOST_TLS_STREAM_H

#include "tls-profile.h"

enum bp_stream_result {
    BP_STREAM_OK,
    BP_STREAM_WANT_READ,
    BP_STREAM_WANT_WRITE,
    BP_STREAM_EOF,
    BP_STREAM_FAILED
};

struct bp_tls_stream {
    SSL *ssl;
    enum bp_tls_layer layer;
    int require_carrier_client_certificate;
    int handshake_verified;
    int failed;
    int write_closed;
    unsigned long error;
};

/* Вызывающий код владеет SSL и задаёт ему BIO, роль и проверку имени.
 * Закрепление ключа внутреннего узла выполняет вызывающий код после
 * рукопожатия и до передачи прикладных данных.
 * Один поток обслуживает все операции. После WANT_* повторяем ту же
 * операцию, сохраняя исходные аргументы записи до её завершения. */
void bp_tls_stream_init(struct bp_tls_stream *stream, SSL *ssl,
                        enum bp_tls_layer layer, int require_carrier_client_certificate);
enum bp_stream_result bp_tls_stream_handshake(struct bp_tls_stream *stream);
enum bp_stream_result bp_tls_stream_read(struct bp_tls_stream *stream,
                                         void *buffer, size_t capacity, size_t *received);
enum bp_stream_result bp_tls_stream_write(struct bp_tls_stream *stream,
                                          const void *buffer, size_t length, size_t *sent);

/* Закрывает только запись. Чтение продолжается до BP_STREAM_EOF. */
enum bp_stream_result bp_tls_stream_close_write(struct bp_tls_stream *stream);

#endif
