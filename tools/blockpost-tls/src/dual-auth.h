/* SPDX-License-Identifier: MIT */
#ifndef BLOCKPOST_DUAL_AUTH_H
#define BLOCKPOST_DUAL_AUTH_H

#include <openssl/ssl.h>

enum {
    BP_BPI4_SIZE = 2742,
    BP_DUAL_AUTH_MAX_SIGNATURE_SIZE = 104
};

/* Пишет только канонические открытые SPKI. На отказе *written равен нулю.
 * Декодер отдаёт два ключа, которые освобождает вызывающий через EVP_PKEY_free.
 * Выходные указатели декодера должны быть разными и не владеть ключами. */
int bp_bpi4_encode(const EVP_PKEY *mldsa87, const EVP_PKEY *p384,
                   unsigned char *output, size_t capacity, size_t *written);
int bp_bpi4_decode(const unsigned char *input, size_t length,
                   EVP_PKEY **mldsa87, EVP_PKEY **p384);

/* Вызывать после завершения проверенного внутреннего mTLS. Роль подписанта
 * берётся из SSL. Передача DER-подписи и сравнение BPI4 с закреплённой
 * идентичностью остаются у вызывающего. Все функции возвращают 1 на успехе. */
int bp_dual_auth_sign(SSL *ssl, const unsigned char *local_bpi4, size_t length,
                       EVP_PKEY *p384_private, unsigned char *signature,
                       size_t capacity, size_t *written);
int bp_dual_auth_verify(SSL *ssl, const unsigned char *peer_bpi4, size_t length,
                         const unsigned char *signature, size_t signature_length);

#endif
