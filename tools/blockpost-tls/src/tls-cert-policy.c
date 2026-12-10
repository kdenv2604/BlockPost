/* SPDX-License-Identifier: MIT */
#include "tls-cert-policy.h"
#include "inner-identity.h"

#include <openssl/pem.h>
#include <openssl/x509v3.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

enum { bp_max_ca_bundle = 256 * 1024 };

static int bp_is_layer(enum bp_tls_layer layer)
{
    return layer == BP_TLS_TCP || layer == BP_TLS_WSS
           || layer == BP_TLS_QUIC || layer == BP_TLS_INNER;
}

static int bp_mldsa87(X509 *certificate)
{
    const EVP_PKEY *key;

    if (certificate == NULL || X509_get_signature_nid(certificate) != NID_ML_DSA_87)
        return 0;
    key = X509_get0_pubkey(certificate);
    return key != NULL && EVP_PKEY_is_a(key, "ML-DSA-87") == 1;
}

static int bp_chain_is_mldsa87(const STACK_OF(X509) *chain)
{
    for (int i = 0; i < sk_X509_num(chain); ++i) {
        if (!bp_mldsa87(sk_X509_value(chain, i)))
            return 0;
    }
    return 1;
}

static size_t bp_asn1_length(const ASN1_STRING *value)
{
#if OPENSSL_VERSION_NUMBER >= 0x40100000L
    return ASN1_STRING_get_length(value);
#else
    const int length = ASN1_STRING_length(value);
    return length > 0 ? (size_t)length : 0U;
#endif
}

static int bp_leaf_has_san(X509 *certificate, int inner)
{
    GENERAL_NAMES *names = X509_get_ext_d2i(certificate, NID_subject_alt_name,
                                           NULL, NULL);
    int found = 0;

    for (int i = 0; i < sk_GENERAL_NAME_num(names) && !found; ++i) {
        int type;
        const void *value = GENERAL_NAME_get0_value(sk_GENERAL_NAME_value(names, i),
                                                    &type);
        const ASN1_STRING *name;
        const unsigned char *data;
        size_t length;

        if (type != GEN_DNS && type != GEN_IPADD)
            continue;
        name = value;
        if (name == NULL || (length = bp_asn1_length(name)) == 0U)
            continue;
        data = ASN1_STRING_get0_data(name);
        if (data == NULL)
            continue;
        if (type == GEN_IPADD) {
            found = !inner && (length == 4 || length == 16);
        } else if (inner) {
            found = length == sizeof(BP_TLS_INNER_NAME) - 1U
                    && memcmp(data, BP_TLS_INNER_NAME, length) == 0;
        } else {
            found = memchr(data, 0, length) == NULL;
        }
    }
    GENERAL_NAMES_free(names);
    return found;
}

static int bp_within_validity(X509 *certificate)
{
    const time_t current = time(NULL);
    ASN1_TIME *now;
    int before;
    int after;

    if (current == (time_t)-1)
        return 0;
    now = ASN1_TIME_set(NULL, current);
    if (now == NULL)
        return 0;
    before = ASN1_TIME_compare(X509_get0_notBefore(certificate), now);
    after = ASN1_TIME_compare(X509_get0_notAfter(certificate), now);
    ASN1_TIME_free(now);
    return before >= -1 && before <= 0 && after == 1;
}

static int bp_leaf_ok(X509 *certificate, int inner, int server)
{
    const uint32_t flags = X509_get_extension_flags(certificate);
    const uint32_t usage = X509_get_key_usage(certificate);
    const uint32_t purpose = server ? XKU_SSL_SERVER : XKU_SSL_CLIENT;

    if ((flags & (EXFLAG_CA | EXFLAG_INVALID | EXFLAG_CRITICAL)) != 0
        || (flags & EXFLAG_KUSAGE) == 0 || (usage & KU_DIGITAL_SIGNATURE) == 0
        || (flags & EXFLAG_XKUSAGE) == 0
        || (X509_get_extended_key_usage(certificate) & purpose) == 0
        || !bp_within_validity(certificate))
        return 0;
    if (inner && ((flags & EXFLAG_BCONS) == 0 || usage != KU_DIGITAL_SIGNATURE))
        return 0;
    return bp_leaf_has_san(certificate, inner);
}

static int bp_self_signed(X509 *certificate)
{
    const unsigned char *subject;
    const unsigned char *issuer;
    size_t subject_length;
    size_t issuer_length;
    EVP_PKEY *key;

    if (X509_NAME_get0_der(X509_get_subject_name(certificate),
                           &subject, &subject_length) != 1
        || X509_NAME_get0_der(X509_get_issuer_name(certificate),
                              &issuer, &issuer_length) != 1
        || subject_length != issuer_length || memcmp(subject, issuer, issuer_length) != 0)
        return 0;
    key = X509_get0_pubkey(certificate);
    return key != NULL && X509_verify(certificate, key) == 1;
}

/* TLS may include the leaf in the untrusted input stack. A singleton
   identity never permits an additional wire certificate. */
static int bp_single_leaf(const STACK_OF(X509) *chain, const X509 *leaf)
{
    return chain == NULL || sk_X509_num(chain) == 0
           || (sk_X509_num(chain) == 1 && X509_cmp(sk_X509_value(chain, 0), leaf) == 0);
}

static int bp_reject(X509_STORE_CTX *store)
{
    X509_STORE_CTX_set_error(store, X509_V_ERR_APPLICATION_VERIFICATION);
    return 0;
}

static int bp_verify_chain(int ok, X509_STORE_CTX *store)
{
    X509 *certificate = X509_STORE_CTX_get_current_cert(store);
    SSL *ssl;

    if (!bp_mldsa87(certificate))
        return bp_reject(store);
    if (X509_STORE_CTX_get_error_depth(store) != 0)
        return ok;
    ssl = X509_STORE_CTX_get_ex_data(store, SSL_get_ex_data_X509_STORE_CTX_idx());
    if (ssl != NULL && !bp_leaf_ok(certificate, 0, !SSL_is_server(ssl)))
        return bp_reject(store);
    if (!bp_chain_is_mldsa87(X509_STORE_CTX_get0_untrusted(store)))
        return bp_reject(store);
    return ok;
}

static int bp_verify_single(int ok, X509_STORE_CTX *store, int inner)
{
    X509 *certificate = X509_STORE_CTX_get_current_cert(store);
    const int error = X509_STORE_CTX_get_error(store);
    SSL *ssl = X509_STORE_CTX_get_ex_data(store, SSL_get_ex_data_X509_STORE_CTX_idx());

    if (!inner && (ok != 0 || error != X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT))
        return bp_verify_chain(ok, store);
    if (ssl == NULL || X509_STORE_CTX_get_error_depth(store) != 0
        || !bp_mldsa87(certificate)
        || !bp_single_leaf(X509_STORE_CTX_get0_untrusted(store), certificate)
        || !bp_leaf_ok(certificate, inner, !SSL_is_server(ssl))
        || !bp_self_signed(certificate))
        return bp_reject(store);

    /* OpenSSL continues normal name, time and purpose validation after the
       explicit exception for this depth-zero self-signed certificate. */
    if (ok == 0 && error != X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT)
        return 0;
    X509_STORE_CTX_set_error(store, X509_V_OK);
    return 1;
}

static int bp_verify_inner(int ok, X509_STORE_CTX *store)
{
    return bp_verify_single(ok, store, 1);
}

static int bp_verify_self_signed_ip(int ok, X509_STORE_CTX *store)
{
    return bp_verify_single(ok, store, 0);
}

int bp_tls_cert_install(SSL_CTX *context, enum bp_tls_layer layer)
{
    X509_VERIFY_PARAM *parameters;

    if (context == NULL || !bp_is_layer(layer))
        return 0;
    parameters = SSL_CTX_get0_param(context);
    X509_VERIFY_PARAM_set_hostflags(parameters, X509_CHECK_FLAG_NEVER_CHECK_SUBJECT
                                                | X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
    if (layer == BP_TLS_INNER
        && X509_VERIFY_PARAM_set1_host(parameters, BP_TLS_INNER_NAME, 0U) != 1)
        return 0;
    SSL_CTX_set_verify(context, SSL_CTX_get_verify_mode(context),
                       layer == BP_TLS_INNER ? bp_verify_inner : bp_verify_chain);
    return 1;
}

static int bp_ascii_alpha(unsigned char character)
{
    return (character >= 'A' && character <= 'Z')
           || (character >= 'a' && character <= 'z');
}

static int bp_ascii_alnum(unsigned char character)
{
    return bp_ascii_alpha(character) || (character >= '0' && character <= '9');
}

static int bp_valid_dns_name(const char *name)
{
    const size_t length = strlen(name);
    size_t label = 0;

    if (length == 0U || length > 253U)
        return 0;
    for (size_t i = 0; i < length; ++i) {
        const unsigned char character = (unsigned char)name[i];
        if (character == '.') {
            if (label == 0U || name[i - 1U] == '-')
                return 0;
            label = 0;
        } else {
            if ((!bp_ascii_alnum(character) && (character != '-' || label == 0U))
                || ++label > 63U)
                return 0;
        }
    }
    return label != 0U && name[length - 1U] != '-';
}

static int bp_store_has_items(X509_STORE *store)
{
    STACK_OF(X509_OBJECT) *objects = X509_STORE_get1_objects(store);
    int configured;

    if (objects == NULL)
        return 1;
    configured = sk_X509_OBJECT_num(objects) > 0;
    sk_X509_OBJECT_pop_free(objects, X509_OBJECT_free);
    return configured;
}

static int bp_has_carrier_ca(SSL *ssl)
{
    X509_STORE *store = NULL;
    X509_STORE *context_store = SSL_CTX_get_cert_store(SSL_get_SSL_CTX(ssl));
    int configured;

#ifdef _MSC_VER
    char *value = NULL;
    configured = _dupenv_s(&value, NULL, "BLOCKPOST_PQ_CA_FILE") != 0
                 || (value != NULL && value[0] != '\0');
    free(value);
#else
    const char *value = getenv("BLOCKPOST_PQ_CA_FILE");
    configured = value != NULL && value[0] != '\0';
#endif
    if (configured || context_store == NULL || bp_store_has_items(context_store)
        || SSL_get0_verify_cert_store(ssl, &store) != 1)
        return 1;
    return store != NULL && store != context_store && bp_store_has_items(store);
}

int bp_tls_cert_set_peer_name(SSL *ssl, const char *name, int allow_self_signed_ip)
{
    ASN1_OCTET_STRING *ip;
    int configured;

    /* До QUIC handshake внутренний SSL может ещё сообщать серверную роль.
     * Для настройки имени ориентируемся на метод внешнего QUIC контекста. */
    if (ssl == NULL || (SSL_is_quic(ssl) ? SSL_CTX_is_server(SSL_get_SSL_CTX(ssl))
                                          : SSL_is_server(ssl)) || name == NULL
        || SSL_get_verify_callback(ssl) == bp_verify_inner
        || (allow_self_signed_ip != 0 && allow_self_signed_ip != 1))
        return 0;
    ip = a2i_IPADDRESS(name);
    if (ip == NULL) {
        return allow_self_signed_ip == 0 && bp_valid_dns_name(name)
               && SSL_set_tlsext_host_name(ssl, name) == 1
               && X509_VERIFY_PARAM_set1_host(SSL_get0_param(ssl), name, 0U) == 1;
    }

    if (allow_self_signed_ip != 0 && bp_has_carrier_ca(ssl)) {
        ASN1_OCTET_STRING_free(ip);
        return 0;
    }
    configured = X509_VERIFY_PARAM_set1_ip(SSL_get0_param(ssl),
                    ASN1_STRING_get0_data(ip), bp_asn1_length(ip));
    ASN1_OCTET_STRING_free(ip);
    if (configured != 1)
        return 0;
    if (allow_self_signed_ip != 0)
        SSL_set_verify(ssl, SSL_VERIFY_PEER, bp_verify_self_signed_ip);
    return 1;
}

int bp_tls_cert_absolute_path(const char *path)
{
    if (path == NULL || path[0] == '\0')
        return 0;
#ifdef _WIN32
    return (bp_ascii_alpha((unsigned char)path[0]) && path[1] == ':'
            && (path[2] == '/' || path[2] == '\\'))
           || (path[0] == '\\' && path[1] == '\\' && path[2] != '\0');
#else
    return path[0] == '/';
#endif
}

static int bp_ascii_space(unsigned char character)
{
    return character == ' ' || character == '\r' || character == '\n'
           || character == '\t' || character == '\v' || character == '\f';
}

static int bp_add_ca(X509_STORE *store, const unsigned char **bytes, size_t *left)
{
    static const char header_line[] = "-----BEGIN CERTIFICATE-----";
    BIO *pem;
    char *label = NULL;
    char *header = NULL;
    unsigned char *der = NULL;
    long length = 0L;
    X509 *certificate = NULL;
    int result = 0;

    if (*left < sizeof(header_line) - 1U
        || memcmp(*bytes, header_line, sizeof(header_line) - 1U) != 0)
        return 0;
    pem = BIO_new_mem_buf(*bytes, (int)*left);
    if (pem == NULL)
        return 0;
    if (PEM_read_bio(pem, &label, &header, &der, &length) == 1
        && label != NULL && strcmp(label, "CERTIFICATE") == 0
        && header != NULL && header[0] == '\0' && der != NULL && length > 0) {
        const unsigned char *next = der;
        const size_t remaining = BIO_ctrl_pending(pem);
        certificate = d2i_X509(NULL, &next, length);
        if (remaining < *left && next == der + length && bp_mldsa87(certificate)
            && X509_STORE_add_cert(store, certificate) == 1) {
            *bytes += *left - remaining;
            *left = remaining;
            result = 1;
        }
    }
    X509_free(certificate);
    OPENSSL_free(der);
    OPENSSL_free(header);
    OPENSSL_free(label);
    BIO_free(pem);
    return result;
}

int bp_tls_cert_load_ca_file(SSL_CTX *context, const char *absolute_path)
{
    BIO *file;
    unsigned char *buffer;
    size_t used = 0U;
    X509_STORE *store = NULL;
    int result = 0;

    if (context == NULL || !bp_tls_cert_absolute_path(absolute_path))
        return 0;
    file = BIO_new_file(absolute_path, "rb");
    if (file == NULL)
        return 0;
    buffer = OPENSSL_malloc(bp_max_ca_bundle + 1U);
    if (buffer == NULL)
        goto done;
    while (used < bp_max_ca_bundle + 1U) {
        size_t count = 0U;
        if (BIO_read_ex(file, buffer + used, bp_max_ca_bundle + 1U - used, &count) != 1)
            break;
        if (count == 0U)
            break;
        used += count;
    }
    if (used == 0U || used > bp_max_ca_bundle || BIO_eof(file) != 1)
        goto done;
    store = X509_STORE_new();
    if (store != NULL) {
        const unsigned char *bytes = buffer;
        int populated = 0;

        while (used != 0U) {
            while (used != 0U && bp_ascii_space(*bytes)) {
                ++bytes;
                --used;
            }
            if (used == 0U)
                break;
            if (!bp_add_ca(store, &bytes, &used))
                goto done;
            populated = 1;
        }
        if (populated) {
            SSL_CTX_set_cert_store(context, store);
            store = NULL;
            result = 1;
        }
    }

done:
    X509_STORE_free(store);
    OPENSSL_free(buffer);
    BIO_free(file);
    return result;
}

int bp_tls_cert_check_local(SSL_CTX *context, enum bp_tls_role role,
                            enum bp_tls_layer layer)
{
    X509 *leaf;
    STACK_OF(X509) *chain = NULL;
    X509_STORE_CTX *verify;
    int result;

    if (context == NULL || (role != BP_TLS_CLIENT && role != BP_TLS_SERVER)
        || !bp_is_layer(layer))
        return 0;
    leaf = SSL_CTX_get0_certificate(context);
    if (!bp_mldsa87(leaf) || !bp_leaf_ok(leaf, layer == BP_TLS_INNER,
                                       role == BP_TLS_SERVER)
        || SSL_CTX_check_private_key(context) != 1
        || SSL_CTX_get0_chain_certs(context, &chain) != 1)
        return 0;
    if (layer == BP_TLS_INNER)
        return bp_single_leaf(chain, leaf) && bp_self_signed(leaf);
    if (!bp_chain_is_mldsa87(chain))
        return 0;
    if (bp_single_leaf(chain, leaf) && bp_self_signed(leaf))
        return 1;

    verify = X509_STORE_CTX_new();
    if (verify == NULL)
        return 0;
    result = X509_STORE_CTX_init(verify, SSL_CTX_get_cert_store(context), leaf, chain)
             == 1;
    if (result) {
        X509_STORE_CTX_set_verify_cb(verify, bp_verify_chain);
        result = X509_STORE_CTX_set_purpose(verify,
                    role == BP_TLS_SERVER ? X509_PURPOSE_SSL_SERVER
                                          : X509_PURPOSE_SSL_CLIENT) == 1
                 && X509_verify_cert(verify) == 1;
    }
    X509_STORE_CTX_free(verify);
    return result;
}

int bp_tls_cert_check_peer(SSL *ssl, enum bp_tls_layer layer)
{
    X509 *leaf;
    const STACK_OF(X509) *presented;
    const STACK_OF(X509) *verified;

    if (ssl == NULL || !bp_is_layer(layer))
        return 0;
    leaf = SSL_get0_peer_certificate(ssl);
    if (!bp_mldsa87(leaf) || !bp_leaf_ok(leaf, layer == BP_TLS_INNER,
                                       !SSL_is_server(ssl)))
        return 0;
    presented = SSL_get_peer_cert_chain(ssl);
    verified = SSL_get0_verified_chain(ssl);
    if (verified == NULL || !bp_chain_is_mldsa87(presented)
        || !bp_chain_is_mldsa87(verified))
        return 0;
    if (layer == BP_TLS_INNER)
        return bp_single_leaf(presented, leaf) && bp_single_leaf(verified, leaf)
               && bp_self_signed(leaf);
    if (!SSL_is_server(ssl)) {
        X509_VERIFY_PARAM *parameters = SSL_get0_param(ssl);
        if (X509_VERIFY_PARAM_get0_host(parameters, 0) == NULL) {
            char *ip = X509_VERIFY_PARAM_get1_ip_asc(parameters);
            if (ip == NULL)
                return 0;
            OPENSSL_free(ip);
        }
    }
    return 1;
}
