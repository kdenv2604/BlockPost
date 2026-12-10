/* SPDX-License-Identifier: MIT */
#ifndef BLOCKPOST_TRANSPORT_IDENTITY_H
#define BLOCKPOST_TRANSPORT_IDENTITY_H

#include "tls-profile.h"

/* Выбирает явно настроенный набор УЦ или стандартное хранилище для DNS.
 * IP-исключение доступно только клиенту и только при пустой настройке. */
int bp_configure_carrier_trust(SSL_CTX *context, int ip_literal, int *self_signed_ip);

/* Источник mTLS один для всех входов. При обязательном клиентском сертификате
 * принимается только заданный явно файл доверенных УЦ. */
SSL_CTX *bp_carrier_server_ctx_new(enum bp_tls_layer layer, int *require_client_certificate);

/* Сертификат открытый, закрытый ключ считывается из бинарного stdin. */
int bp_load_carrier_identity(SSL_CTX *context, enum bp_tls_layer layer,
                             const char *certificate_file, int key_fd);

/* При заданном публичном сертификате читает из stdin один кадр u32be + PKCS#8 PEM.
 * При NULL не читает stdin. Следующие после кадра байты принадлежат приложению. */
int bp_load_carrier_client_identity(SSL_CTX *context, enum bp_tls_layer layer,
                                    const char *certificate_file);

#endif
