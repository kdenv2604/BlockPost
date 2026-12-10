/* SPDX-License-Identifier: MIT */
#ifndef BLOCKPOST_TLS_RELAY_H
#define BLOCKPOST_TLS_RELAY_H

#include "net-socket.h"
#include "tls-stream.h"

struct bp_tls_relay {
    struct bp_tls_stream *stream;
    BIO *wire;
    bp_socket socket;
    int received_peer_bytes;
    int transport_eof;
};

/* Все операции выполняет один поток. SSL и оба сокета остаются у вызывающего.
 * Присоединяемся до рукопожатия, пока у SSL ещё нет BIO. */
enum bp_net_result bp_tls_relay_attach(struct bp_tls_relay *relay,
                                      struct bp_tls_stream *stream, bp_socket tls_socket,
                                      int *native_error);
enum bp_net_result bp_tls_relay_handshake(struct bp_tls_relay *relay, uint64_t deadline_ms,
                                         int *native_error);

/* До начала туннеля используются для ограниченного HTTP Upgrade заголовка.
 * Чтение возвращает ровно доступные байты, не читая следующий буфер приложения. */
enum bp_net_result bp_tls_relay_read_some(struct bp_tls_relay *relay, void *buffer,
                                          size_t capacity, size_t *received,
                                          uint64_t deadline_ms, int *native_error);
enum bp_net_result bp_tls_relay_write_all(struct bp_tls_relay *relay, const void *buffer,
                                          size_t length, uint64_t deadline_ms,
                                          int *native_error);
enum bp_net_result bp_tls_relay_close_write(struct bp_tls_relay *relay,
                                            uint64_t deadline_ms, int *native_error);

/* Вызвать после проверки TLS и, где требуется, ключа удалённого узла.
 * BP_NET_OK подтверждает оба направления TLS close_notify и выданный вывод. */
enum bp_net_result bp_tls_relay_run(struct bp_tls_relay *relay, bp_socket plain_socket,
                                   int *native_error);

/* Callback сам закрывает запись plain_socket и возвращает 1 при успехе.
 * Он вызывается после доставки всех входящих байтов и получения close_notify. */
enum bp_net_result bp_tls_relay_run_with_output(struct bp_tls_relay *relay,
                                               bp_socket plain_socket,
                                               int (*close_output)(void *),
                                               void *output_context, int *native_error);

/* Вызывать после подтверждённого EOF защищённого потока и доставки всех его байтов. */
int bp_relay_shutdown_output(bp_socket socket, int input_eof, int *native_error);
void bp_tls_relay_cleanup(struct bp_tls_relay *relay);

#endif
