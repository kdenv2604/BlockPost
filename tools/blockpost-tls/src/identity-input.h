/* SPDX-License-Identifier: MIT */
#ifndef BLOCKPOST_IDENTITY_INPUT_H
#define BLOCKPOST_IDENTITY_INPUT_H

#include <openssl/evp.h>

/* Читает один кадр u16be(len) || PKCS#8 DER (не более 512 байт DER).
 * Дескриптор остаётся у вызывающего кода. В Windows он должен быть в _O_BINARY.
 * Возвращённый ключ нужно освободить через EVP_PKEY_free. При отказе вернёт NULL. */
EVP_PKEY *bp_read_mldsa87_identity(int input_fd);

#endif
