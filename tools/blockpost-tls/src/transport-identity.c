/* SPDX-License-Identifier: MIT */
#include "transport-identity.h"
#include "dual-keys.h"
#include "tls-cert-policy.h"

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/pem.h>

#ifdef _WIN32
#include <io.h>
#else
#include <unistd.h>
#endif

enum { bp_max_carrier_key_pem = 256 * 1024 };

static int configure_carrier_trust(SSL_CTX *context, int ip_literal, int require_explicit_ca,
                                    int *self_signed_ip)
{
#ifdef _MSC_VER
    char *ca_file = NULL;
    if (_dupenv_s(&ca_file, NULL, "BLOCKPOST_PQ_CA_FILE") != 0)
        return 0;
#else
    const char *ca_file = getenv("BLOCKPOST_PQ_CA_FILE");
#endif

    const int explicit_ca = ca_file != NULL && ca_file[0] != '\0';
    const int ok = explicit_ca ? bp_tls_cert_load_ca_file(context, ca_file)
                               : !require_explicit_ca &&
                                 (ip_literal || SSL_CTX_set_default_verify_paths(context) == 1);
    *self_signed_ip = !require_explicit_ca && !explicit_ca && ip_literal;
#ifdef _MSC_VER
    free(ca_file);
#endif
    return ok;
}

int bp_configure_carrier_trust(SSL_CTX *context, int ip_literal, int *self_signed_ip)
{
    return configure_carrier_trust(context, ip_literal, 0, self_signed_ip);
}

SSL_CTX *bp_carrier_server_ctx_new(enum bp_tls_layer layer, int *require_client_certificate)
{
    int self_signed_ip;
#ifdef _MSC_VER
    char *value = NULL;
    if (_dupenv_s(&value, NULL, "BLOCKPOST_REQUIRE_CARRIER_CLIENT_CERT") != 0)
        return NULL;
#else
    const char *value = getenv("BLOCKPOST_REQUIRE_CARRIER_CLIENT_CERT");
#endif

    const int required = value != NULL && strcmp(value, "1") == 0;
    const int valid = required || value == NULL || strcmp(value, "0") == 0;
#ifdef _MSC_VER
    free(value);
#endif
    if (!valid) {
        fputs("BLOCKPOST_REQUIRE_CARRIER_CLIENT_CERT must be 0 or 1\n", stderr);
        return NULL;
    }

    SSL_CTX *context = bp_tls_ctx_new(BP_TLS_SERVER, layer, required);
    if (context == NULL)
        return NULL;
    if (!configure_carrier_trust(context, 0, required, &self_signed_ip)) {
        if (required)
            fputs("Carrier client certificates require a valid BLOCKPOST_PQ_CA_FILE\n", stderr);
        SSL_CTX_free(context);
        return NULL;
    }
    *require_client_certificate = required;
    return context;
}

static int read_key_pem(int fd, unsigned char *buffer, size_t capacity, size_t *length)
{
    *length = 0;
    while (*length < capacity) {
#ifdef _WIN32
        const int count = _read(fd, buffer + *length, (unsigned int)(capacity - *length));
#else
        const ssize_t count = read(fd, buffer + *length, capacity - *length);
#endif
        if (count < 0 && errno == EINTR)
            continue;
        if (count <= 0)
            return count == 0 && *length != 0;
        *length += (size_t)count;
    }
    return 0;
}

static EVP_PKEY *decode_carrier_key(const unsigned char *bytes, size_t length)
{
    static const char header_line[] = "-----BEGIN PRIVATE KEY-----";
    BIO *pem = NULL;
    char *label = NULL;
    char *headers = NULL;
    unsigned char *der = NULL;
    long der_length = 0;
    PKCS8_PRIV_KEY_INFO *info = NULL;
    EVP_PKEY *key = NULL;

    if (length < sizeof(header_line) - 1U
        || memcmp(bytes, header_line, sizeof(header_line) - 1U) != 0)
        return NULL;
    pem = BIO_new_mem_buf(bytes, (int)length);
    if (pem == NULL
        || PEM_read_bio_ex(pem, &label, &headers, &der, &der_length,
                           PEM_FLAG_SECURE | PEM_FLAG_ONLY_B64) != 1
        || label == NULL || strcmp(label, "PRIVATE KEY") != 0
        || headers == NULL || headers[0] != '\0' || der == NULL || der_length <= 0)
        goto finished;

    const size_t remaining = BIO_ctrl_pending(pem);
    if (remaining > length)
        goto finished;
    for (size_t i = length - remaining; i < length; ++i) {
        if (bytes[i] != ' ' && bytes[i] != '\r' && bytes[i] != '\n' && bytes[i] != '\t')
            goto finished;
    }
    const unsigned char *next = der;
    const ASN1_OBJECT *oid = NULL;
    info = d2i_PKCS8_PRIV_KEY_INFO(NULL, &next, der_length);
    if (info != NULL && next == der + der_length
        && PKCS8_pkey_get0(&oid, NULL, NULL, NULL, info)
        && OBJ_obj2nid(oid) == NID_ML_DSA_87)
        key = EVP_PKCS82PKEY(info);

finished:
    PKCS8_PRIV_KEY_INFO_free(info);
    OPENSSL_secure_clear_free(der, der_length > 0 ? (size_t)der_length : 0U);
    if (headers != NULL)
        OPENSSL_secure_clear_free(headers, strlen(headers) + 1U);
    if (label != NULL)
        OPENSSL_secure_clear_free(label, strlen(label) + 1U);
    BIO_free(pem);
    return key;
}

static int install_carrier_key(SSL_CTX *context, enum bp_tls_role role, enum bp_tls_layer layer,
                                const unsigned char *key_bytes, size_t length)
{
    EVP_PKEY *key = decode_carrier_key(key_bytes, length);
    const int ok = key != NULL && EVP_PKEY_is_a(key, "ML-DSA-87") == 1
                   && SSL_CTX_use_PrivateKey(context, key) == 1
                   && bp_tls_cert_check_local(context, role, layer);
    EVP_PKEY_free(key);
    return ok;
}

int bp_load_carrier_identity(SSL_CTX *context, enum bp_tls_layer layer,
                             const char *certificate_file, int key_fd)
{
    unsigned char *key_bytes = NULL;
    size_t length = 0;
    int ok = 0;

    if (!bp_tls_cert_absolute_path(certificate_file)
        || SSL_CTX_use_certificate_chain_file(context, certificate_file) != 1)
        goto finished;
    key_bytes = OPENSSL_malloc(bp_max_carrier_key_pem + 1U);
    /* Родитель закрывает stdin сразу после одного PEM. Читаем с ограничением,
     * чтобы отклонить слишком большой файл до передачи в декодер. */
    if (key_bytes == NULL || !read_key_pem(key_fd, key_bytes, bp_max_carrier_key_pem + 1U, &length))
        goto finished;
    ok = install_carrier_key(context, BP_TLS_SERVER, layer, key_bytes, length);

finished:
    OPENSSL_clear_free(key_bytes, bp_max_carrier_key_pem + 1U);
    return ok;
}

int bp_load_carrier_client_identity(SSL_CTX *context, enum bp_tls_layer layer,
                                    const char *certificate_file)
{
    unsigned char header[4];
#ifdef _WIN32
    const int key_fd = _fileno(stdin);
#else
    const int key_fd = STDIN_FILENO;
#endif

    if (certificate_file == NULL)
        return 1;
    if (!bp_tls_cert_absolute_path(certificate_file)
        || SSL_CTX_use_certificate_chain_file(context, certificate_file) != 1
        || !bp_identity_pipe_read_exact(key_fd, header, sizeof(header)))
        return 0;
    const uint32_t length = ((uint32_t)header[0] << 24) | ((uint32_t)header[1] << 16)
                            | ((uint32_t)header[2] << 8) | header[3];
    if (length == 0 || length > (uint32_t)bp_max_carrier_key_pem)
        return 0;

    unsigned char *key_bytes = OPENSSL_malloc(length);
    /* В клиентском процессе stdin остаётся открытым для relay. Читаем ровно
     * заявленную длину и сразу освобождаем временный закрытый буфер. */
    const int ok = key_bytes != NULL && bp_identity_pipe_read_exact(key_fd, key_bytes, length)
                   && install_carrier_key(context, BP_TLS_CLIENT, layer, key_bytes, length);
    OPENSSL_clear_free(key_bytes, length);
    return ok;
}
