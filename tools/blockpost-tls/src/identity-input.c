/* SPDX-License-Identifier: MIT */
#include "identity-input.h"

#include <errno.h>
#include <stddef.h>

#include <openssl/crypto.h>
#include <openssl/objects.h>
#include <openssl/x509.h>

#ifdef _WIN32
#include <io.h>
#else
#include <unistd.h>
#endif

enum {
    BP_IDENTITY_MAX_DER = 512,
    BP_ML_DSA_SEED_TAG = 0x80,
    BP_ML_DSA_SEED_SIZE = 32
};

static int read_exact(int fd, unsigned char *buffer, size_t length)
{
    while (length != 0) {
#ifdef _WIN32
        int received = _read(fd, buffer, (unsigned int)length);
#else
        ssize_t received = read(fd, buffer, length);
#endif
        if (received < 0 && errno == EINTR) {
            continue;
        }
        if (received <= 0) {
            return 0;
        }

        buffer += (size_t)received;
        length -= (size_t)received;
    }
    return 1;
}

static EVP_PKEY *parse_canonical_identity(const unsigned char *der, size_t length)
{
    unsigned char canonical_der[BP_IDENTITY_MAX_DER];
    unsigned char *encoded = canonical_der;
    const unsigned char *consumed = der;
    const unsigned char *seed = NULL;
    const ASN1_OBJECT *oid = NULL;
    const X509_ALGOR *algorithm = NULL;
    ASN1_OBJECT *canonical_oid = NULL;
    unsigned char *canonical_seed = NULL;
    PKCS8_PRIV_KEY_INFO *canonical = NULL;
    EVP_PKEY *key = NULL;
    int seed_length = 0;
    int parameter_type;
    int canonical_length;

    PKCS8_PRIV_KEY_INFO *input = d2i_PKCS8_PRIV_KEY_INFO(NULL, &consumed, (long)length);
    if (input == NULL || consumed != der + length || PKCS8_pkey_get0_attrs(input) != NULL ||
        !PKCS8_pkey_get0(&oid, &seed, &seed_length, &algorithm, input) ||
        OBJ_obj2nid(oid) != NID_ML_DSA_87 || seed_length != BP_ML_DSA_SEED_SIZE + 2 ||
        seed[0] != BP_ML_DSA_SEED_TAG || seed[1] != BP_ML_DSA_SEED_SIZE) {
        goto cleanup;
    }
    X509_ALGOR_get0(NULL, &parameter_type, NULL, algorithm);
    if (parameter_type != V_ASN1_UNDEF) {
        goto cleanup;
    }

    /* В RFC 9881 seed — 32 байта в поле [0]. Новый PKCS#8 фиксирует версию 0
     * и отсутствие атрибутов и данных открытого ключа. Сверка всего DER также
     * отклоняет BER и не зависит от того, как провайдер экспортирует ключи. */
    canonical = PKCS8_PRIV_KEY_INFO_new();
    canonical_oid = OBJ_dup(OBJ_nid2obj(NID_ML_DSA_87));
    canonical_seed = OPENSSL_memdup(seed, (size_t)seed_length);
    if (canonical == NULL || canonical_oid == NULL || canonical_seed == NULL ||
        !PKCS8_pkey_set0(canonical, canonical_oid, 0, V_ASN1_UNDEF, NULL,
                        canonical_seed, seed_length)) {
        goto cleanup;
    }
    canonical_oid = NULL;
    canonical_seed = NULL;

    canonical_length = i2d_PKCS8_PRIV_KEY_INFO(canonical, NULL);
    if (canonical_length <= 0 || (size_t)canonical_length != length ||
        i2d_PKCS8_PRIV_KEY_INFO(canonical, &encoded) != canonical_length ||
        encoded != canonical_der + length || CRYPTO_memcmp(canonical_der, der, length) != 0) {
        goto cleanup;
    }

    key = EVP_PKCS82PKEY(canonical);
    if (key != NULL && !EVP_PKEY_is_a(key, "ML-DSA-87")) {
        EVP_PKEY_free(key);
        key = NULL;
    }

cleanup:
    OPENSSL_cleanse(canonical_der, sizeof(canonical_der));
    OPENSSL_clear_free(canonical_seed, (size_t)seed_length);
    ASN1_OBJECT_free(canonical_oid);
    /* PKCS8_PRIV_KEY_INFO_free очищает поле privateKey в объектах OpenSSL. */
    PKCS8_PRIV_KEY_INFO_free(canonical);
    PKCS8_PRIV_KEY_INFO_free(input);
    return key;
}

EVP_PKEY *bp_read_mldsa87_identity(int input_fd)
{
    unsigned char header[2];
    unsigned char der[BP_IDENTITY_MAX_DER];
    EVP_PKEY *key = NULL;

    if (input_fd >= 0 && read_exact(input_fd, header, sizeof(header))) {
        size_t length = ((size_t)header[0] << 8) | header[1];
        /* Размер запроса к fd ограничен текущим кадром. За ним идёт поток приложения. */
        if (length != 0 && length <= sizeof(der) && read_exact(input_fd, der, length)) {
            key = parse_canonical_identity(der, length);
        }
    }
    OPENSSL_cleanse(der, sizeof(der));
    return key;
}
