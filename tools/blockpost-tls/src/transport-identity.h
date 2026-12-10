/* SPDX-License-Identifier: MIT */
#ifndef BLOCKPOST_TRANSPORT_IDENTITY_H
#define BLOCKPOST_TRANSPORT_IDENTITY_H

#include "tls-profile.h"

/* Выбирает явно настроенный набор УЦ или стандартное хранилище для DNS.
 * IP-исключение доступно только клиенту и только при пустой настройке. */
int bp_configure_carrier_trust(SSL_CTX *context, int ip_literal, int *self_signed_ip);

/* Сертификат открытый, закрытый ключ считывается из бинарного stdin. */
int bp_load_carrier_identity(SSL_CTX *context, enum bp_tls_layer layer,
                             const char *certificate_file, int key_fd);

#endif
