/* SPDX-License-Identifier: MIT */
#ifndef BLOCKPOST_QUIC_STREAM_H
#define BLOCKPOST_QUIC_STREAM_H

#include "net-socket.h"
#include <openssl/ssl.h>

enum { BP_QUIC_HANDSHAKE_MS = 5000, BP_QUIC_IDLE_MS = 9000 };

int bp_quic_enable_liveness(SSL_CTX *context);
enum bp_net_result bp_quic_handshake(SSL *connection, bp_socket udp,
                                     uint64_t deadline, int shared_udp, int *native_error);
enum bp_net_result bp_quic_wait(SSL *connection, bp_socket udp, bp_socket local,
                                unsigned local_events, uint64_t deadline, int shared_udp,
                                int *native_error);
enum bp_net_result bp_quic_relay(SSL *connection, SSL *stream, bp_socket udp, bp_socket local,
                                 int shared_udp, int (*is_stopping)(void *), void *stop_context,
                                 int (*close_output)(void *), void *output_context,
                                 int *native_error);
enum bp_net_result bp_quic_finish_connection(SSL *connection, bp_socket udp, int *native_error);

#endif
