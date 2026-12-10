/* SPDX-License-Identifier: MIT */
#ifndef BLOCKPOST_INNER_CHANNEL_H
#define BLOCKPOST_INNER_CHANNEL_H

#include "tls-relay.h"

struct bp_inner_channel {
    SSL *ssl;
    struct bp_tls_stream stream;
    struct bp_tls_relay relay;
    bp_socket socket;
    int attached;
};

/* Выстраивает транспорт и проверяет внутренний mTLS. Перед передачей
 * прикладного трафика вызывающий код обязан подтвердить BPI4 соседа. */
int bp_inner_channel_open(struct bp_inner_channel *channel, enum bp_tls_role role,
                           const char *bridge, int identity_fd, int *native_error);
int bp_inner_channel_open_with_key(struct bp_inner_channel *channel, enum bp_tls_role role,
                                    const char *bridge, EVP_PKEY *identity, int *native_error);
void bp_inner_channel_close(struct bp_inner_channel *channel);

#endif
