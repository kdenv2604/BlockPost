/* SPDX-License-Identifier: MIT */
#include "inner-identity.h"

#include <openssl/bn.h>
#include <openssl/rand.h>
#include <openssl/x509v3.h>

static int new_serial(X509 *certificate)
{
    unsigned char bytes[16];
    if (RAND_bytes(bytes, (int)sizeof(bytes)) != 1)
        return 0;
    bytes[0] |= 1U;
    BIGNUM *number = BN_bin2bn(bytes, (int)sizeof(bytes), NULL);
    const int ok = number != NULL
                   && BN_to_ASN1_INTEGER(number, X509_get_serialNumber(certificate)) != NULL;
    BN_free(number);
    return ok;
}

static int add_extension(X509 *certificate, int nid, const char *value)
{
    X509_EXTENSION *extension = X509V3_EXT_nconf_nid(NULL, NULL, nid, value);
    const int ok = extension != NULL && X509_add_ext(certificate, extension, -1) == 1;
    X509_EXTENSION_free(extension);
    return ok;
}

int bp_tls_install_inner_identity(SSL_CTX *context, EVP_PKEY *key)
{
    if (context == NULL || key == NULL || EVP_PKEY_is_a(key, "ML-DSA-87") != 1)
        return 0;
    X509 *certificate = X509_new();
    X509_NAME *name = X509_NAME_new();
    int ok = 0;

    if (certificate != NULL && name != NULL
        && X509_set_version(certificate, 2L) == 1
        && new_serial(certificate)
        && X509_NAME_add_entry_by_NID(name, NID_commonName, MBSTRING_ASC,
                                      (const unsigned char *)BP_TLS_INNER_NAME,
                                      -1, -1, 0) == 1
        && X509_set_subject_name(certificate, name) == 1
        && X509_set_issuer_name(certificate, name) == 1
        && X509_set_pubkey(certificate, key) == 1
        && X509_gmtime_adj(X509_getm_notBefore(certificate), -300L) != NULL
        && X509_gmtime_adj(X509_getm_notAfter(certificate), 86400L) != NULL
        && add_extension(certificate, NID_basic_constraints, "critical,CA:FALSE")
        && add_extension(certificate, NID_key_usage, "critical,digitalSignature")
        && add_extension(certificate, NID_subject_alt_name, "DNS:" BP_TLS_INNER_NAME)
        && add_extension(certificate, NID_ext_key_usage, "serverAuth,clientAuth")
        && X509_sign(certificate, key, NULL) > 0) {
        /* Привязка постоянного ключа соседа проверяется отдельно после mTLS.
         * Сертификат подтверждает владение ключом в данном соединении. */
        ok = SSL_CTX_use_cert_and_key(context, certificate, key, NULL, 0) == 1;
    }

    X509_NAME_free(name);
    X509_free(certificate);
    return ok;
}
