/* SPDX-License-Identifier: MIT */
#ifndef BLOCKPOST_INNER_IDENTITY_H
#define BLOCKPOST_INNER_IDENTITY_H

#include <openssl/ssl.h>

#define BP_TLS_INNER_NAME "blockpost-gateway.invalid"

/* Добавляет краткоживущий сертификат к существующему ключу узла. */
int bp_tls_install_inner_identity(SSL_CTX *context, EVP_PKEY *key);

#endif
