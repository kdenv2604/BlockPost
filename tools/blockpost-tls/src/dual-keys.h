/* SPDX-License-Identifier: MIT */
#ifndef BLOCKPOST_DUAL_KEYS_H
#define BLOCKPOST_DUAL_KEYS_H

#include <openssl/evp.h>

int bp_identity_pipe_read_exact(int fd, unsigned char *output, size_t size);

struct bp_dual_keys {
    EVP_PKEY *mldsa87;
    EVP_PKEY *p384;
};

/* Читает только два кадра PKCS#8 из бинарного fd. Выход не должен владеть
 * ключами до вызова. Дескриптор остаётся у вызывающего; ключи освобождает clear. */
int bp_dual_keys_read(int fd, struct bp_dual_keys *keys);
void bp_dual_keys_clear(struct bp_dual_keys *keys);

/* Команды используют бинарные системные потоки после bp_stdio_prepare().
 * Generate выдаёт закрытые ключи только в pipe. Public проверяет EOF после ключей.
 * Обе команды возвращают 1 на успехе и 0 на отказе. */
int bp_identity_generate(void);
int bp_identity_public(void);

#endif
