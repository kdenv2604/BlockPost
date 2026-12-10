/* SPDX-License-Identifier: MIT */
#include "dual-keys.h"
#include "dual-auth.h"
#include "identity-input.h"
#include "transport-tcp.h"

#include <errno.h>
#include <stdint.h>
#include <stdio.h>

#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/objects.h>
#include <openssl/x509.h>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <io.h>
#include <windows.h>
#else
#include <sys/stat.h>
#include <unistd.h>
#endif

enum {
    BP_LENGTH_SIZE = 2,
    BP_RESPONSE_HEADER_SIZE = 1 + BP_LENGTH_SIZE,
    BP_MLDSA87_SEED_SIZE = 32,
    BP_MLDSA87_SEED_TAG = 0x80,
    BP_MLDSA87_PKCS8_SIZE = 54,
    BP_P384_PKCS8_SIZE = 185,
    BP_DUAL_KEYS_PAYLOAD_SIZE = BP_LENGTH_SIZE + BP_MLDSA87_PKCS8_SIZE
                                + BP_LENGTH_SIZE + BP_P384_PKCS8_SIZE
};

/* Все вызовы читают не более одного ограниченного кадра. */
static int read_input(int fd, unsigned char *output, size_t size)
{
#ifdef _WIN32
    int count;
#else
    ssize_t count;
#endif
    do {
#ifdef _WIN32
        count = _read(fd, output, (unsigned int)size);
#else
        count = read(fd, output, size);
#endif
    } while (count < 0 && errno == EINTR);
    return (int)count;
}

int bp_identity_pipe_read_exact(int fd, unsigned char *output, size_t size)
{
    while (size != 0) {
        const int count = read_input(fd, output, size);
        if (count <= 0)
            return 0;
        output += (size_t)count;
        size -= (size_t)count;
    }
    return 1;
}

static void write_length(unsigned char *output, size_t size)
{
    output[0] = (unsigned char)(size >> 8);
    output[1] = (unsigned char)(size & 255U);
}

static int encode_pkcs8(const PKCS8_PRIV_KEY_INFO *record, unsigned char *output, size_t size)
{
    if (i2d_PKCS8_PRIV_KEY_INFO(record, NULL) != (int)size)
        return 0;
    unsigned char *end = output;
    return i2d_PKCS8_PRIV_KEY_INFO(record, &end) == (int)size && end == output + size;
}

static int set_p384_encoding(EVP_PKEY *key)
{
    /* Полный SEC1 ECPrivateKey остаётся внутри PKCS#8. Кривая названа
     * во внешнем AlgorithmIdentifier, открытая точка записана несжатой. */
    return EVP_PKEY_set_utf8_string_param(key, OSSL_PKEY_PARAM_EC_ENCODING,
                                         OSSL_PKEY_EC_ENCODING_GROUP) == 1
        && EVP_PKEY_set_utf8_string_param(key, OSSL_PKEY_PARAM_EC_POINT_CONVERSION_FORMAT,
                                          OSSL_PKEY_EC_POINT_CONVERSION_FORMAT_UNCOMPRESSED) == 1
        && EVP_PKEY_set_int_param(key, OSSL_PKEY_PARAM_EC_INCLUDE_PUBLIC, 1) == 1;
}

static int encode_p384(EVP_PKEY *key, unsigned char der[BP_P384_PKCS8_SIZE])
{
    PKCS8_PRIV_KEY_INFO *canonical = set_p384_encoding(key) ? EVP_PKEY2PKCS8(key) : NULL;
    const int ok = canonical != NULL && encode_pkcs8(canonical, der, BP_P384_PKCS8_SIZE);
    /* PKCS8_PRIV_KEY_INFO_free очищает поле privateKey в объектах OpenSSL. */
    PKCS8_PRIV_KEY_INFO_free(canonical);
    return ok;
}

static EVP_PKEY *decode_p384(const unsigned char der[BP_P384_PKCS8_SIZE])
{
    unsigned char canonical_der[BP_P384_PKCS8_SIZE];
    const unsigned char *end = der;
    const ASN1_OBJECT *oid = NULL;
    const X509_ALGOR *algorithm = NULL;
    const void *parameters = NULL;
    int parameter_type = V_ASN1_UNDEF;
    EVP_PKEY *key = NULL;
    EVP_PKEY *result = NULL;
    EVP_PKEY_CTX *check = NULL;
    PKCS8_PRIV_KEY_INFO *record = d2i_PKCS8_PRIV_KEY_INFO(NULL, &end, BP_P384_PKCS8_SIZE);

    if (record == NULL || end != der + BP_P384_PKCS8_SIZE || PKCS8_pkey_get0_attrs(record) != NULL
        || !PKCS8_pkey_get0(&oid, NULL, NULL, &algorithm, record) || oid == NULL || algorithm == NULL
        || OBJ_obj2nid(oid) != NID_X9_62_id_ecPublicKey)
        goto finished;
    X509_ALGOR_get0(NULL, &parameter_type, &parameters, algorithm);
    if (parameter_type != V_ASN1_OBJECT || parameters == NULL
        || OBJ_obj2nid((const ASN1_OBJECT *)parameters) != NID_secp384r1)
        goto finished;

    key = EVP_PKCS82PKEY(record);
    if (key == NULL || EVP_PKEY_is_a(key, "EC") != 1 || !encode_p384(key, canonical_der)
        || CRYPTO_memcmp(canonical_der, der, BP_P384_PKCS8_SIZE) != 0)
        goto finished;
    check = EVP_PKEY_CTX_new_from_pkey(NULL, key, NULL);
    if (check == NULL || EVP_PKEY_private_check(check) != 1 || EVP_PKEY_pairwise_check(check) != 1)
        goto finished;
    result = key;
    key = NULL;

finished:
    OPENSSL_cleanse(canonical_der, sizeof(canonical_der));
    EVP_PKEY_CTX_free(check);
    EVP_PKEY_free(key);
    PKCS8_PRIV_KEY_INFO_free(record);
    return result;
}

int bp_dual_keys_read(int fd, struct bp_dual_keys *keys)
{
    if (keys == NULL)
        return 0;
    *keys = (struct bp_dual_keys) {0};
    if (fd < 0 || (keys->mldsa87 = bp_read_mldsa87_identity(fd)) == NULL)
        return 0;

    unsigned char header[BP_LENGTH_SIZE];
    unsigned char der[BP_P384_PKCS8_SIZE];
    if (bp_identity_pipe_read_exact(fd, header, sizeof(header))
        && (((size_t)header[0] << 8) | header[1]) == sizeof(der)
        && bp_identity_pipe_read_exact(fd, der, sizeof(der)))
        keys->p384 = decode_p384(der);
    OPENSSL_cleanse(der, sizeof(der));
    if (keys->p384 != NULL)
        return 1;
    bp_dual_keys_clear(keys);
    return 0;
}

void bp_dual_keys_clear(struct bp_dual_keys *keys)
{
    if (keys != NULL) {
        EVP_PKEY_free(keys->mldsa87);
        EVP_PKEY_free(keys->p384);
        *keys = (struct bp_dual_keys) {0};
    }
}

static int encode_mldsa87_seed(EVP_PKEY *key, unsigned char der[BP_MLDSA87_PKCS8_SIZE])
{
    unsigned char seed[2 + BP_MLDSA87_SEED_SIZE] = { BP_MLDSA87_SEED_TAG, BP_MLDSA87_SEED_SIZE };
    unsigned char *owned_seed = NULL;
    ASN1_OBJECT *oid = NULL;
    PKCS8_PRIV_KEY_INFO *record = NULL;
    size_t seed_length = 0;
    int ok = 0;

    /* RFC 9881: только seed [0], без развёрнутого закрытого ключа.
     * EVP_PKEY2PKCS8 для ML-DSA по умолчанию может сохранить оба значения. */
    if (EVP_PKEY_get_octet_string_param(key, OSSL_PKEY_PARAM_ML_DSA_SEED, seed + 2,
                                       BP_MLDSA87_SEED_SIZE, &seed_length) != 1
        || seed_length != BP_MLDSA87_SEED_SIZE)
        goto finished;
    owned_seed = OPENSSL_memdup(seed, sizeof(seed));
    oid = OBJ_dup(OBJ_nid2obj(NID_ML_DSA_87));
    record = PKCS8_PRIV_KEY_INFO_new();
    if (owned_seed == NULL || oid == NULL || record == NULL
        || !PKCS8_pkey_set0(record, oid, 0, V_ASN1_UNDEF, NULL, owned_seed, (int)sizeof(seed)))
        goto finished;
    owned_seed = NULL;
    oid = NULL;
    ok = encode_pkcs8(record, der, BP_MLDSA87_PKCS8_SIZE);

finished:
    OPENSSL_cleanse(seed, sizeof(seed));
    OPENSSL_clear_free(owned_seed, sizeof(seed));
    ASN1_OBJECT_free(oid);
    PKCS8_PRIV_KEY_INFO_free(record);
    return ok;
}

static int output_is_pipe(void)
{
#ifdef _WIN32
    const int fd = _fileno(stdout);
    const intptr_t handle = fd < 0 ? (intptr_t)-1 : _get_osfhandle(fd);
    return handle != (intptr_t)-1 && GetFileType((HANDLE)handle) == FILE_TYPE_PIPE;
#else
    struct stat status;
    return fstat(STDOUT_FILENO, &status) == 0 && S_ISFIFO(status.st_mode);
#endif
}

static int input_at_eof(int fd)
{
    unsigned char extra;
    const int ok = read_input(fd, &extra, 1) == 0;
    OPENSSL_cleanse(&extra, sizeof(extra));
    return ok;
}

static int write_success(unsigned char *frame, size_t payload_size)
{
    frame[0] = BP_TRANSPORT_READY;
    write_length(frame + 1, payload_size);
    const size_t frame_size = BP_RESPONSE_HEADER_SIZE + payload_size;
    return fwrite(frame, 1, frame_size, stdout) == frame_size && fflush(stdout) == 0;
}

int bp_identity_generate(void)
{
    if (!output_is_pipe()) {
        (void)bp_write_transport_status(BP_TRANSPORT_REJECTED);
        return 0;
    }

    unsigned char frame[BP_RESPONSE_HEADER_SIZE + BP_DUAL_KEYS_PAYLOAD_SIZE];
    unsigned char *ml_frame = frame + BP_RESPONSE_HEADER_SIZE;
    unsigned char *ec_frame = ml_frame + BP_LENGTH_SIZE + BP_MLDSA87_PKCS8_SIZE;
    struct bp_dual_keys keys = {
        .mldsa87 = EVP_PKEY_Q_keygen(NULL, NULL, "ML-DSA-87"),
        .p384 = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "secp384r1")
    };
    int ok = 0;
    if (keys.mldsa87 != NULL && keys.p384 != NULL
        && encode_mldsa87_seed(keys.mldsa87, ml_frame + BP_LENGTH_SIZE)
        && encode_p384(keys.p384, ec_frame + BP_LENGTH_SIZE)) {
        write_length(ml_frame, BP_MLDSA87_PKCS8_SIZE);
        write_length(ec_frame, BP_P384_PKCS8_SIZE);
        /* После начала кадра отказ записи выявляется по оборванному потоку.
         * Второй статус испортил бы границу уже отправленного кадра. */
        ok = write_success(frame, BP_DUAL_KEYS_PAYLOAD_SIZE);
    } else {
        (void)bp_write_transport_status(BP_TRANSPORT_REJECTED);
    }
    OPENSSL_cleanse(frame, sizeof(frame));
    bp_dual_keys_clear(&keys);
    return ok;
}

int bp_identity_public(void)
{
#ifdef _WIN32
    const int fd = _fileno(stdin);
#else
    const int fd = STDIN_FILENO;
#endif
    struct bp_dual_keys keys = {0};
    unsigned char frame[BP_RESPONSE_HEADER_SIZE + BP_BPI4_SIZE];
    size_t written = 0;
    const int prepared = bp_dual_keys_read(fd, &keys) && input_at_eof(fd)
        && bp_bpi4_encode(keys.mldsa87, keys.p384, frame + BP_RESPONSE_HEADER_SIZE, BP_BPI4_SIZE, &written);
    bp_dual_keys_clear(&keys);
    if (prepared)
        return write_success(frame, written);
    (void)bp_write_transport_status(BP_TRANSPORT_REJECTED);
    return 0;
}
