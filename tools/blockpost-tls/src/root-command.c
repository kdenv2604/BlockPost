/* SPDX-License-Identifier: MIT */
#include "root-command.h"
#include "dual-auth.h"
#include "dual-keys.h"
#include "root-binding.h"
#include "transport-tcp.h"

#include <errno.h>
#include <stdint.h>
#include <stdio.h>

#include <openssl/crypto.h>
#include <openssl/objects.h>
#include <openssl/x509.h>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <io.h>
#include <windows.h>
#else
#include <sys/stat.h>
#include <unistd.h>
#endif

static const char root_algorithm[] = "SLH-DSA-SHAKE-256s";

enum {
    BP_LENGTH_SIZE = 2,
    BP_RESPONSE_HEADER_SIZE = 1 + BP_LENGTH_SIZE,
    BP_ROOT_PRIVATE_KEY_SIZE = 128,
    BP_ROOT_PKCS8_SIZE = 150,
    BP_U64_SIZE = 8,
    BP_ROOT_SIGNED_SIZE = BP_ROOT_IDENTITY_SIZE + BP_ROOT_BINDING_SIZE + BP_ROOT_SIGNATURE_SIZE
};

_Static_assert(BP_ROOT_SIGNED_SIZE <= UINT16_MAX, "root framing length");

static int read_frame(int fd, unsigned char *output, size_t length)
{
    unsigned char header[BP_LENGTH_SIZE];
    return bp_identity_pipe_read_exact(fd, header, sizeof(header))
        && (((size_t)header[0] << 8) | header[1]) == length
        && bp_identity_pipe_read_exact(fd, output, length);
}

static int input_at_eof(int fd)
{
    unsigned char extra;
#ifdef _WIN32
    int count;
#else
    ssize_t count;
#endif
    do {
#ifdef _WIN32
        count = _read(fd, &extra, 1);
#else
        count = read(fd, &extra, 1);
#endif
    } while (count < 0 && errno == EINTR);
    OPENSSL_cleanse(&extra, sizeof(extra));
    return count == 0;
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

static uint64_t read_u64be(const unsigned char encoded[BP_U64_SIZE])
{
    uint64_t value = 0;
    for (size_t i = 0; i < BP_U64_SIZE; ++i)
        value = (value << 8) | encoded[i];
    return value;
}

static int write_result(unsigned char *frame, size_t length, int prepared)
{
    if (!prepared) {
        (void)bp_write_transport_status(BP_TRANSPORT_REJECTED);
        return 0;
    }

    frame[0] = BP_TRANSPORT_READY;
    frame[1] = (unsigned char)(length >> 8);
    frame[2] = (unsigned char)(length & 255U);
    const size_t frame_size = BP_RESPONSE_HEADER_SIZE + length;
    /* Если запись уже началась, ошибка обрывает кадр. Второй статус
     * внутри неполного кадра приёмник принял бы за часть данных. */
    return fwrite(frame, 1, frame_size, stdout) == frame_size && fflush(stdout) == 0;
}

static int encode_root(EVP_PKEY *key, unsigned char output[BP_ROOT_PKCS8_SIZE])
{
    PKCS8_PRIV_KEY_INFO *record = EVP_PKEY2PKCS8(key);
    unsigned char *end = output;
    const int ok = record != NULL && i2d_PKCS8_PRIV_KEY_INFO(record, NULL) == BP_ROOT_PKCS8_SIZE
        && i2d_PKCS8_PRIV_KEY_INFO(record, &end) == BP_ROOT_PKCS8_SIZE
        && end == output + BP_ROOT_PKCS8_SIZE;
    /* OpenSSL очищает privateKey при освобождении PKCS#8. */
    PKCS8_PRIV_KEY_INFO_free(record);
    return ok;
}

static EVP_PKEY *decode_root(const unsigned char der[BP_ROOT_PKCS8_SIZE])
{
    unsigned char canonical[BP_ROOT_PKCS8_SIZE];
    const unsigned char *end = der;
    const unsigned char *private_key = NULL;
    const ASN1_OBJECT *oid = NULL;
    const X509_ALGOR *algorithm = NULL;
    int private_length = 0;
    int parameter_type = V_ASN1_UNDEF;
    EVP_PKEY *key = NULL;
    EVP_PKEY_CTX *check = NULL;
    PKCS8_PRIV_KEY_INFO *record = d2i_PKCS8_PRIV_KEY_INFO(NULL, &end, BP_ROOT_PKCS8_SIZE);

    if (record == NULL || end != der + BP_ROOT_PKCS8_SIZE || PKCS8_pkey_get0_attrs(record) != NULL
        || !PKCS8_pkey_get0(&oid, &private_key, &private_length, &algorithm, record)
        || oid == NULL || OBJ_obj2nid(oid) != NID_SLH_DSA_SHAKE_256s || algorithm == NULL
        || private_key == NULL || private_length != BP_ROOT_PRIVATE_KEY_SIZE)
        goto finished;
    X509_ALGOR_get0(NULL, &parameter_type, NULL, algorithm);
    if (parameter_type != V_ASN1_UNDEF)
        goto finished;

    /* Сверяем DER, заново полученный от провайдера. Проверка пары отдельно
     * подтверждает соответствие открытой части, уже входящей в privateKey. */
    key = EVP_PKCS82PKEY(record);
    if (key == NULL || EVP_PKEY_is_a(key, root_algorithm) != 1
        || !encode_root(key, canonical) || CRYPTO_memcmp(canonical, der, sizeof(canonical)) != 0
        || (check = EVP_PKEY_CTX_new_from_pkey(NULL, key, NULL)) == NULL
        || EVP_PKEY_pairwise_check(check) != 1) {
        EVP_PKEY_free(key);
        key = NULL;
    }

finished:
    EVP_PKEY_CTX_free(check);
    PKCS8_PRIV_KEY_INFO_free(record);
    OPENSSL_cleanse(canonical, sizeof(canonical));
    return key;
}

int bp_root_generate(void)
{
    unsigned char frame[BP_RESPONSE_HEADER_SIZE + BP_ROOT_PKCS8_SIZE];
    EVP_PKEY *root = output_is_pipe() ? EVP_PKEY_Q_keygen(NULL, NULL, root_algorithm) : NULL;
    const int prepared = root != NULL && encode_root(root, frame + BP_RESPONSE_HEADER_SIZE);
    EVP_PKEY_free(root);
    const int ok = write_result(frame, BP_ROOT_PKCS8_SIZE, prepared);
    OPENSSL_cleanse(frame, sizeof(frame));
    return ok;
}

int bp_root_sign(void)
{
#ifdef _WIN32
    const int fd = _fileno(stdin);
#else
    const int fd = STDIN_FILENO;
#endif
    unsigned char der[BP_ROOT_PKCS8_SIZE];
    unsigned char bpi4[BP_BPI4_SIZE];
    unsigned char claims[2 * BP_U64_SIZE];
    unsigned char frame[BP_RESPONSE_HEADER_SIZE + BP_ROOT_SIGNED_SIZE];
    unsigned char *root_identity = frame + BP_RESPONSE_HEADER_SIZE;
    unsigned char *binding = root_identity + BP_ROOT_IDENTITY_SIZE;
    unsigned char *signature = binding + BP_ROOT_BINDING_SIZE;
    EVP_PKEY *root = NULL;
    if (fd >= 0 && read_frame(fd, der, sizeof(der))
        && read_frame(fd, bpi4, sizeof(bpi4))
        && bp_identity_pipe_read_exact(fd, claims, sizeof(claims)) && input_at_eof(fd))
        root = decode_root(der);
    OPENSSL_cleanse(der, sizeof(der));

    const int prepared = root != NULL && bp_root_identity_encode(root, root_identity, BP_ROOT_IDENTITY_SIZE)
        && bp_root_binding_sign(root, read_u64be(claims), read_u64be(claims + BP_U64_SIZE),
                               bpi4, sizeof(bpi4), binding, BP_ROOT_BINDING_SIZE,
                               signature, BP_ROOT_SIGNATURE_SIZE);
    EVP_PKEY_free(root);
    return write_result(frame, BP_ROOT_SIGNED_SIZE, prepared);
}
