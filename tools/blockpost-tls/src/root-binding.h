/* SPDX-License-Identifier: MIT */
#ifndef BLOCKPOST_ROOT_BINDING_H
#define BLOCKPOST_ROOT_BINDING_H

#include <stddef.h>
#include <stdint.h>

#include <openssl/evp.h>

enum {
    BP_ROOT_IDENTITY_SIZE = 68,
    BP_ROOT_FINGERPRINT_SIZE = 48,
    BP_ROOT_BINDING_SIZE = 2810,
    BP_ROOT_SIGNATURE_SIZE = 29792,
    BP_ROOT_PROOF_SIZE = BP_ROOT_IDENTITY_SIZE + BP_ROOT_BINDING_SIZE + BP_ROOT_SIGNATURE_SIZE,
    BP_ROOT_CLAIMS_SIZE = BP_ROOT_IDENTITY_SIZE + 16
};

struct bp_root_binding_claims {
    uint64_t serial;
    uint64_t not_after;
};

/* BPR1 || открытый ключ SLH-DSA-SHAKE-256s. Отпечаток — 48 байт
 * SHA-384 от всех 68 байт, включая BPR1. */
int bp_root_identity_encode(const EVP_PKEY *root, unsigned char *output, size_t capacity);
int bp_root_fingerprint(const unsigned char *root_identity, size_t length,
                         unsigned char *fingerprint, size_t capacity);

/* BPB1 || отпечаток BPR1 || serial u64be || notAfter u64be || BPI4.
 * Используются секунды Unix. Срок входит в диапазон 1..INT64_MAX.
 * Подпись отделена от записи, выходные буферы должны быть раздельными. */
int bp_root_binding_sign(EVP_PKEY *root, uint64_t serial, uint64_t not_after,
                          const unsigned char *bpi4, size_t bpi4_length,
                          unsigned char *binding, size_t binding_capacity,
                          unsigned char *signature, size_t signature_capacity);

/* Подтверждает подпись, совпадение с BPI4 уже проверенного узла и границы
 * срока и номера. Вызывающий код отдельно проверяет закрепление и отзыв BPR1.
 * При отказе обязательный выход claims обнуляется. Все функции возвращают 1 на успехе. */
int bp_root_binding_verify(const unsigned char *root_identity, size_t root_length,
                            const unsigned char *proven_bpi4, size_t bpi4_length,
                            const unsigned char *binding, size_t binding_length,
                            const unsigned char *signature, size_t signature_length,
                            uint64_t now, uint64_t minimum_serial,
                            struct bp_root_binding_claims *claims);

#endif
