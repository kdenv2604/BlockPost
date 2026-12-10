/* SPDX-License-Identifier: MIT */
#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#endif

#include "identity-input.h"

#include <stdio.h>
#include <string.h>

#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/objects.h>
#include <openssl/x509.h>

#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#else
#include <unistd.h>
#endif

enum {
    TEST_MAX_DER = 512,
    TEST_SEED_SIZE = 32,
    STREAM_MARKER = 0x7d
};

/* Синтетический seed. В журнал выводятся только названия проверок. */
static const unsigned char synthetic_seed_field[] = {
    0x80, TEST_SEED_SIZE,
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
    16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31
};

static int make_der(unsigned char *der, int nid, int version, int parameter_type,
                    int with_attribute, int seed_tag)
{
    PKCS8_PRIV_KEY_INFO *info = PKCS8_PRIV_KEY_INFO_new();
    ASN1_OBJECT *oid = OBJ_dup(OBJ_nid2obj(nid));
    unsigned char *seed = OPENSSL_memdup(synthetic_seed_field, sizeof(synthetic_seed_field));
    int length = 0;

    if (info == NULL || oid == NULL || seed == NULL) {
        goto cleanup;
    }
    seed[0] = (unsigned char)seed_tag;
    if (!PKCS8_pkey_set0(info, oid, version, parameter_type, NULL,
                        seed, (int)sizeof(synthetic_seed_field))) {
        goto cleanup;
    }
    oid = NULL;
    seed = NULL;
    if (with_attribute && !PKCS8_pkey_add1_attr_by_NID(info, NID_friendlyName,
                                                       V_ASN1_BMPSTRING,
                                                       (const unsigned char *)"\0x", 2)) {
        goto cleanup;
    }

    length = i2d_PKCS8_PRIV_KEY_INFO(info, NULL);
    if (length <= 0 || length >= TEST_MAX_DER || i2d_PKCS8_PRIV_KEY_INFO(info, &der) != length) {
        length = 0;
    }

cleanup:
    OPENSSL_clear_free(seed, sizeof(synthetic_seed_field));
    ASN1_OBJECT_free(oid);
    PKCS8_PRIV_KEY_INFO_free(info);
    return length;
}

static int check_frame(const char *label, unsigned int declared, const unsigned char *bytes,
                       size_t count, int expect_key, int expect_tail)
{
    unsigned char header[2] = {(unsigned char)(declared >> 8), (unsigned char)declared};
    unsigned char left = 0;
    unsigned char actual_seed[TEST_SEED_SIZE];
    size_t actual_seed_size = 0;
    FILE *fixture = NULL;
    EVP_PKEY *key = NULL;
    int passed = 0;
    int fd;

#ifdef _WIN32
    if (tmpfile_s(&fixture) != 0) {
        goto cleanup;
    }
    fd = _fileno(fixture);
    if (_setmode(fd, _O_BINARY) < 0) {
        goto cleanup;
    }
#else
    fixture = tmpfile();
    if (fixture == NULL) {
        goto cleanup;
    }
    fd = fileno(fixture);
#endif
    if (fwrite(header, 1, sizeof(header), fixture) != sizeof(header) ||
        fwrite(bytes, 1, count, fixture) != count ||
        (expect_tail && fputc(STREAM_MARKER, fixture) == EOF) ||
        fflush(fixture) != 0 || fseek(fixture, 0, SEEK_SET) != 0) {
        goto cleanup;
    }

    key = bp_read_mldsa87_identity(fd);
    if ((key != NULL) != expect_key) {
        goto cleanup;
    }
    if (key != NULL && (!EVP_PKEY_is_a(key, "ML-DSA-87") ||
        !EVP_PKEY_get_octet_string_param(key, OSSL_PKEY_PARAM_ML_DSA_SEED,
                                         actual_seed, sizeof(actual_seed), &actual_seed_size) ||
        actual_seed_size != sizeof(actual_seed) ||
        CRYPTO_memcmp(actual_seed, synthetic_seed_field + 2, sizeof(actual_seed)) != 0)) {
        goto cleanup;
    }
    if (expect_tail) {
#ifdef _WIN32
        int received = _read(fd, &left, 1);
#else
        ssize_t received = read(fd, &left, 1);
#endif
        if (received != 1 || left != STREAM_MARKER) {
            goto cleanup;
        }
    }
    passed = 1;

cleanup:
    OPENSSL_cleanse(actual_seed, sizeof(actual_seed));
    EVP_PKEY_free(key);
    if (fixture != NULL) {
        fclose(fixture);
    }
    printf("%s: %s\n", label, passed ? "OK" : "FAIL");
    return passed;
}

int main(void)
{
    static const struct {
        const char *label;
        int nid;
        int version;
        int parameter_type;
        int with_attribute;
        int seed_tag;
    } rejected[] = {
        {"attributes", NID_ML_DSA_87, 0, V_ASN1_UNDEF, 1, 0x80},
        {"ML-DSA-65", NID_ML_DSA_65, 0, V_ASN1_UNDEF, 0, 0x80},
        {"version 1", NID_ML_DSA_87, 1, V_ASN1_UNDEF, 0, 0x80},
        {"NULL parameter", NID_ML_DSA_87, 0, V_ASN1_NULL, 0, 0x80},
        {"incorrect seed tag", NID_ML_DSA_87, 0, V_ASN1_UNDEF, 0, 0x04}
    };
    unsigned char der[TEST_MAX_DER];
    unsigned char ber[TEST_MAX_DER];
    int length = make_der(der, NID_ML_DSA_87, 0, V_ASN1_UNDEF, 0, 0x80);
    int passed = 0;

    puts(OpenSSL_version(OPENSSL_VERSION));
    if (length <= 2 || der[1] >= 128) {
        goto cleanup;
    }

    passed = check_frame("canonical seed and separate application byte", (unsigned int)length,
                         der, (size_t)length, 1, 1);
    passed &= check_frame("truncated DER", (unsigned int)length, der, (size_t)length - 1, 0, 0);
    der[length] = 0;
    passed &= check_frame("extra bytes inside declared DER", (unsigned int)length + 1,
                          der, (size_t)length + 1, 0, 1);
    /* Длинная форма длины BER для значения, которому DER требует короткую форму. */
    ber[0] = der[0];
    ber[1] = 0x81;
    memcpy(ber + 2, der + 1, (size_t)length - 1);
    passed &= check_frame("noncanonical DER", (unsigned int)length + 1,
                          ber, (size_t)length + 1, 0, 1);
    passed &= check_frame("zero-length frame leaves input unread", 0, der, 0, 0, 1);
    passed &= check_frame("oversize frame leaves input unread", TEST_MAX_DER + 1, der, 0, 0, 1);

    for (size_t i = 0; i < sizeof(rejected) / sizeof(rejected[0]); ++i) {
        length = make_der(der, rejected[i].nid, rejected[i].version, rejected[i].parameter_type,
                          rejected[i].with_attribute, rejected[i].seed_tag);
        if (length <= 0) {
            passed = 0;
            goto cleanup;
        }
        passed &= check_frame(rejected[i].label, (unsigned int)length, der, (size_t)length, 0, 1);
    }

cleanup:
    OPENSSL_cleanse(ber, sizeof(ber));
    OPENSSL_cleanse(der, sizeof(der));
    return passed ? 0 : 1;
}
