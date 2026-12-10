/* SPDX-License-Identifier: MIT */
#include "tls-test-fixture.h"

#include <openssl/x509v3.h>

static EVP_PKEY *make_key(const char *algorithm, const char *group)
{
    EVP_PKEY *key = NULL;
    EVP_PKEY_CTX *context = EVP_PKEY_CTX_new_from_name(NULL, algorithm, NULL);

    if (context == NULL || EVP_PKEY_keygen_init(context) <= 0 ||
        (group != NULL && EVP_PKEY_CTX_set_group_name(context, group) <= 0) ||
        EVP_PKEY_generate(context, &key) <= 0) {
        EVP_PKEY_free(key);
        key = NULL;
    }
    EVP_PKEY_CTX_free(context);
    return key;
}

static bool add_extension(X509 *certificate, X509V3_CTX *context,
                          int nid, const char *value)
{
    X509_EXTENSION *extension = X509V3_EXT_nconf_nid(NULL, context, nid, value);
    bool added = extension != NULL && X509_add_ext(certificate, extension, -1) == 1;

    X509_EXTENSION_free(extension);
    return added;
}

static X509 *make_certificate(EVP_PKEY *key, long serial, const char *name,
                              X509 *issuer, EVP_PKEY *issuer_key,
                              bool is_ca, const char *alt_name, const char *purpose)
{
    X509 *certificate = X509_new();
    X509_NAME *subject = X509_NAME_new();
    X509V3_CTX context;
    const EVP_MD *digest = EVP_PKEY_is_a(issuer_key, "EC") ? EVP_sha384() : NULL;

    if (certificate == NULL || subject == NULL || X509_set_version(certificate, 2) != 1 ||
        ASN1_INTEGER_set(X509_get_serialNumber(certificate), serial) != 1 ||
        X509_gmtime_adj(X509_getm_notBefore(certificate), -60) == NULL ||
        X509_gmtime_adj(X509_getm_notAfter(certificate), 3600) == NULL ||
        X509_NAME_add_entry_by_txt(subject, "CN", MBSTRING_ASC,
                                   (const unsigned char *)name, -1, -1, 0) != 1 ||
        X509_set_subject_name(certificate, subject) != 1 ||
        X509_set_issuer_name(certificate, issuer == NULL ? subject : X509_get_subject_name(issuer)) != 1 ||
        X509_set_pubkey(certificate, key) != 1)
        goto failed;

    X509V3_set_ctx(&context, issuer == NULL ? certificate : issuer, certificate, NULL, NULL, 0);
    if (!add_extension(certificate, &context, NID_basic_constraints,
                       is_ca ? "critical,CA:TRUE" : "critical,CA:FALSE") ||
        !add_extension(certificate, &context, NID_key_usage,
                       is_ca ? "critical,keyCertSign,cRLSign" : "critical,digitalSignature") ||
        !add_extension(certificate, &context, NID_subject_key_identifier, "hash"))
        goto failed;
    if ((issuer != NULL &&
         !add_extension(certificate, &context, NID_authority_key_identifier, "keyid:always")) ||
        (alt_name != NULL && !add_extension(certificate, &context, NID_subject_alt_name, alt_name)) ||
        (purpose != NULL && !add_extension(certificate, &context, NID_ext_key_usage, purpose)))
        goto failed;
    if (X509_sign(certificate, issuer_key, digest) <= 0)
        goto failed;
    X509_NAME_free(subject);
    return certificate;

failed:
    X509_NAME_free(subject);
    X509_free(certificate);
    return NULL;
}

bool make_fixture(struct fixture *keys)
{
    keys->ca_key = make_key("ML-DSA-87", NULL);
    keys->server_key = make_key("ML-DSA-87", NULL);
    keys->client_key = make_key("ML-DSA-87", NULL);
    keys->classical_ca_key = make_key("EC", "secp384r1");
    if (keys->ca_key == NULL || keys->server_key == NULL || keys->client_key == NULL ||
        keys->classical_ca_key == NULL)
        return false;
    keys->ca_cert = make_certificate(keys->ca_key, 1, "BlockPost test CA", NULL,
                                     keys->ca_key, true, NULL, NULL);
    keys->classical_ca_cert = make_certificate(keys->classical_ca_key, 2, "P-384 test CA",
                                              NULL, keys->classical_ca_key, true, NULL, NULL);
    if (keys->ca_cert == NULL || keys->classical_ca_cert == NULL)
        return false;
    keys->server_cert = make_certificate(keys->server_key, 3, "localhost", keys->ca_cert,
                                         keys->ca_key, false, "DNS:localhost", "serverAuth");
    keys->client_cert = make_certificate(keys->client_key, 4, "client.localhost", keys->ca_cert,
                                         keys->ca_key, false, "DNS:client.localhost", "clientAuth");
    keys->no_san_cert = make_certificate(keys->server_key, 7, "localhost", keys->ca_cert,
                                         keys->ca_key, false, NULL, "serverAuth");
    keys->no_eku_cert = make_certificate(keys->server_key, 8, "localhost", keys->ca_cert,
                                         keys->ca_key, false, "DNS:localhost", NULL);
    keys->wrong_eku_cert = make_certificate(keys->server_key, 9, "localhost", keys->ca_cert,
                                            keys->ca_key, false, "DNS:localhost", "clientAuth");
    /* Same ML-DSA issuer key as the ordinary leaf uses, but now backed by P-384. */
    keys->cross_signed_ca_cert = make_certificate(keys->ca_key, 10, "BlockPost test CA",
                                                  keys->classical_ca_cert,
                                                  keys->classical_ca_key, true, NULL, NULL);
    return keys->server_cert != NULL && keys->client_cert != NULL &&
           keys->no_san_cert != NULL && keys->no_eku_cert != NULL &&
           keys->wrong_eku_cert != NULL && keys->cross_signed_ca_cert != NULL;
}

void free_fixture(struct fixture *keys)
{
    X509_free(keys->cross_signed_ca_cert);
    X509_free(keys->classical_ca_cert);
    X509_free(keys->wrong_eku_cert);
    X509_free(keys->no_eku_cert);
    X509_free(keys->no_san_cert);
    X509_free(keys->client_cert);
    X509_free(keys->server_cert);
    X509_free(keys->ca_cert);
    EVP_PKEY_free(keys->client_key);
    EVP_PKEY_free(keys->server_key);
    EVP_PKEY_free(keys->ca_key);
    EVP_PKEY_free(keys->classical_ca_key);
}

bool load_identity(SSL_CTX *context, X509 *certificate, EVP_PKEY *key)
{
    return SSL_CTX_use_certificate(context, certificate) == 1 &&
           SSL_CTX_use_PrivateKey(context, key) == 1 &&
           SSL_CTX_check_private_key(context) == 1;
}
