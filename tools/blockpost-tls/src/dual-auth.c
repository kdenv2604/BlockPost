/* SPDX-License-Identifier: MIT */
#include "dual-auth.h"
#include "tls-profile.h"

#include <string.h>

#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/objects.h>
#include <openssl/x509.h>

static const unsigned char bpi4_magic[] = { 'B', 'P', 'I', '4' };
static const unsigned char transcript_domain[] = "BlockPost dual-auth v1";
static const char exporter_label[] = "EXPORTER-BlockPost-dual-auth-v1";

enum {
    BP_MLDSA87_KEY_SIZE = 2592,
    BP_P384_POINT_SIZE = 97,
    /* Длины канонических SPKI с нужными OID и несжатой точкой P-384. */
    BP_MLDSA87_SPKI_SIZE = 2614,
    BP_P384_SPKI_SIZE = 120,
    BP_MLDSA87_SPKI_OFFSET = sizeof(bpi4_magic) + 2,
    BP_P384_LENGTH_OFFSET = BP_MLDSA87_SPKI_OFFSET + BP_MLDSA87_SPKI_SIZE,
    BP_P384_SPKI_OFFSET = BP_P384_LENGTH_OFFSET + 2,
    BP_EXPORTER_SIZE = 64,
    BP_TRANSCRIPT_ROLE_SIZE = sizeof("server"),
    BP_TRANSCRIPT_SIZE = sizeof(transcript_domain) + BP_TRANSCRIPT_ROLE_SIZE
                         + BP_EXPORTER_SIZE + BP_MLDSA87_SPKI_SIZE
};

_Static_assert(BP_P384_SPKI_OFFSET + BP_P384_SPKI_SIZE == BP_BPI4_SIZE, "BPI4 size");
_Static_assert(sizeof("client") == BP_TRANSCRIPT_ROLE_SIZE, "dual-auth role size");

static int read_length(const unsigned char *bytes)
{
    return (int)bytes[0] * 256 + (int)bytes[1];
}

static void write_length(unsigned char *bytes, unsigned size)
{
    bytes[0] = (unsigned char)(size >> 8);
    bytes[1] = (unsigned char)(size & 255U);
}

static int encode_spki(const EVP_PKEY *key, unsigned char *output, size_t expected_size)
{
    if (i2d_PUBKEY(key, NULL) != (int)expected_size)
        return 0;
    unsigned char *next = output;
    return i2d_PUBKEY(key, &next) == (int)expected_size && next == output + expected_size;
}

static EVP_PKEY *decode_spki(const unsigned char *input, size_t length, int expected_nid)
{
    const unsigned char *next = input;
    X509_PUBKEY *spki = d2i_X509_PUBKEY(NULL, &next, (long)length);
    ASN1_OBJECT *algorithm = NULL;
    X509_ALGOR *algorithm_identifier = NULL;
    EVP_PKEY *key = NULL;
    EVP_PKEY_CTX *check = NULL;
    EVP_PKEY *result = NULL;
    const unsigned char *public_bytes = NULL;
    int public_length = 0;
    int parameter_type = V_ASN1_UNDEF;
    const void *parameter_value = NULL;
    unsigned char canonical[BP_MLDSA87_SPKI_SIZE];

    if (spki == NULL || next != input + length
        || X509_PUBKEY_get0_param(&algorithm, &public_bytes, &public_length,
                                  &algorithm_identifier, spki) != 1
        || algorithm == NULL || OBJ_obj2nid(algorithm) != expected_nid
        || algorithm_identifier == NULL || public_bytes == NULL)
        goto finished;
    X509_ALGOR_get0(NULL, &parameter_type, &parameter_value, algorithm_identifier);
    if (expected_nid == NID_ML_DSA_87) {
        if (parameter_type != V_ASN1_UNDEF || public_length != BP_MLDSA87_KEY_SIZE)
            goto finished;
    } else if (parameter_type != V_ASN1_OBJECT || parameter_value == NULL
               || OBJ_obj2nid((const ASN1_OBJECT *)parameter_value) != NID_secp384r1
               || public_length != BP_P384_POINT_SIZE || public_bytes[0] != 4) {
        goto finished;
    }

    key = X509_PUBKEY_get(spki);
    if (key == NULL || !encode_spki(key, canonical, length) || memcmp(input, canonical, length) != 0)
        goto finished;
    if (expected_nid == NID_X9_62_id_ecPublicKey) {
        check = EVP_PKEY_CTX_new_from_pkey(NULL, key, NULL);
        if (check == NULL || EVP_PKEY_public_check(check) != 1)
            goto finished;
    }
    result = key;
    key = NULL;

finished:
    EVP_PKEY_CTX_free(check);
    EVP_PKEY_free(key);
    X509_PUBKEY_free(spki);
    return result;
}

int bp_bpi4_decode(const unsigned char *input, size_t length,
                   EVP_PKEY **mldsa87, EVP_PKEY **p384)
{
    if (mldsa87 == NULL || p384 == NULL || mldsa87 == p384)
        return 0;
    *mldsa87 = NULL;
    *p384 = NULL;
    if (input == NULL || length != BP_BPI4_SIZE
        || memcmp(input, bpi4_magic, sizeof(bpi4_magic)) != 0
        || read_length(input + sizeof(bpi4_magic)) != BP_MLDSA87_SPKI_SIZE
        || read_length(input + BP_P384_LENGTH_OFFSET) != BP_P384_SPKI_SIZE)
        return 0;

    EVP_PKEY *ml = decode_spki(input + BP_MLDSA87_SPKI_OFFSET, BP_MLDSA87_SPKI_SIZE, NID_ML_DSA_87);
    if (ml == NULL)
        return 0;
    EVP_PKEY *ec = decode_spki(input + BP_P384_SPKI_OFFSET, BP_P384_SPKI_SIZE, NID_X9_62_id_ecPublicKey);
    if (ec == NULL) {
        EVP_PKEY_free(ml);
        return 0;
    }
    *mldsa87 = ml;
    *p384 = ec;
    return 1;
}

int bp_bpi4_encode(const EVP_PKEY *mldsa87, const EVP_PKEY *p384,
                   unsigned char *output, size_t capacity, size_t *written)
{
    if (written == NULL)
        return 0;
    *written = 0;
    if (mldsa87 == NULL || p384 == NULL || output == NULL || capacity < BP_BPI4_SIZE)
        return 0;

    unsigned char identity[BP_BPI4_SIZE];
    memcpy(identity, bpi4_magic, sizeof(bpi4_magic));
    write_length(identity + sizeof(bpi4_magic), BP_MLDSA87_SPKI_SIZE);
    write_length(identity + BP_P384_LENGTH_OFFSET, BP_P384_SPKI_SIZE);
    if (!encode_spki(mldsa87, identity + BP_MLDSA87_SPKI_OFFSET, BP_MLDSA87_SPKI_SIZE)
        || !encode_spki(p384, identity + BP_P384_SPKI_OFFSET, BP_P384_SPKI_SIZE))
        return 0;

    EVP_PKEY *ml = NULL;
    EVP_PKEY *ec = NULL;
    if (!bp_bpi4_decode(identity, sizeof(identity), &ml, &ec))
        return 0;
    EVP_PKEY_free(ml);
    EVP_PKEY_free(ec);
    memcpy(output, identity, sizeof(identity));
    *written = sizeof(identity);
    return 1;
}

static EVP_PKEY *prepare_transcript(SSL *ssl, int local, const unsigned char *identity,
                                    size_t length, unsigned char transcript[BP_TRANSCRIPT_SIZE])
{
    EVP_PKEY *ml = NULL;
    EVP_PKEY *ec = NULL;
    EVP_PKEY *result = NULL;
    if (ssl == NULL || SSL_is_init_finished(ssl) != 1 || !bp_tls_check(ssl, BP_TLS_INNER, 0)
        || !bp_bpi4_decode(identity, length, &ml, &ec))
        goto finished;

    /* Сравниваем ключ BPI4 с сертификатом именно этого соединения, иначе
     * подпись могла бы удостоверить ключ ML-DSA-87, не доказанный в mTLS. */
    X509 *certificate = local ? SSL_get_certificate(ssl) : SSL_get0_peer_certificate(ssl);
    EVP_PKEY *certificate_key = certificate == NULL ? NULL : X509_get0_pubkey(certificate);
    if (certificate_key == NULL || EVP_PKEY_eq(certificate_key, ml) != 1)
        goto finished;

    const int server_signs = (SSL_is_server(ssl) != 0) == local;
    const char *role = server_signs ? "server" : "client";
    unsigned char *context = transcript + sizeof(transcript_domain);
    unsigned char *exporter = context + BP_TRANSCRIPT_ROLE_SIZE;
    memcpy(transcript, transcript_domain, sizeof(transcript_domain));
    memcpy(context, role, BP_TRANSCRIPT_ROLE_SIZE);
    /* В контексте exporter роль без NUL. В подписываемом сообщении два
     * разделителя NUL уже включены строками домена и роли. */
    if (SSL_export_keying_material(ssl, exporter, BP_EXPORTER_SIZE, exporter_label,
                                    sizeof(exporter_label) - 1, context,
                                    BP_TRANSCRIPT_ROLE_SIZE - 1, 1) != 1)
        goto finished;
    memcpy(exporter + BP_EXPORTER_SIZE, identity + BP_MLDSA87_SPKI_OFFSET, BP_MLDSA87_SPKI_SIZE);
    result = ec;
    ec = NULL;

finished:
    EVP_PKEY_free(ml);
    EVP_PKEY_free(ec);
    return result;
}

static int canonical_signature(const unsigned char *signature, size_t length)
{
    if (signature == NULL || length == 0 || length > BP_DUAL_AUTH_MAX_SIGNATURE_SIZE)
        return 0;
    const unsigned char *next = signature;
    ECDSA_SIG *decoded = d2i_ECDSA_SIG(NULL, &next, (long)length);
    unsigned char encoded[BP_DUAL_AUTH_MAX_SIGNATURE_SIZE];
    unsigned char *end = encoded;
    const int ok = decoded != NULL && next == signature + length
        && i2d_ECDSA_SIG(decoded, NULL) == (int)length
        && i2d_ECDSA_SIG(decoded, &end) == (int)length && end == encoded + length
        && memcmp(signature, encoded, length) == 0;
    ECDSA_SIG_free(decoded);
    return ok;
}

int bp_dual_auth_sign(SSL *ssl, const unsigned char *local_bpi4, size_t length,
                       EVP_PKEY *p384_private, unsigned char *signature,
                       size_t capacity, size_t *written)
{
    if (written == NULL)
        return 0;
    *written = 0;
    if (p384_private == NULL || signature == NULL || capacity == 0)
        return 0;

    unsigned char transcript[BP_TRANSCRIPT_SIZE];
    unsigned char encoded[BP_DUAL_AUTH_MAX_SIGNATURE_SIZE];
    size_t encoded_length = sizeof(encoded);
    EVP_PKEY *p384 = prepare_transcript(ssl, 1, local_bpi4, length, transcript);
    EVP_MD_CTX *context = EVP_MD_CTX_new();
    const int ok = p384 != NULL && EVP_PKEY_eq(p384_private, p384) == 1 && context != NULL
        && EVP_DigestSignInit_ex(context, NULL, "SHA384", NULL, NULL, p384_private, NULL) == 1
        && EVP_DigestSign(context, encoded, &encoded_length, transcript, sizeof(transcript)) == 1
        && encoded_length <= capacity && canonical_signature(encoded, encoded_length);
    if (ok) {
        memcpy(signature, encoded, encoded_length);
        *written = encoded_length;
    }
    OPENSSL_cleanse(transcript, sizeof(transcript));
    EVP_MD_CTX_free(context);
    EVP_PKEY_free(p384);
    return ok;
}

int bp_dual_auth_verify(SSL *ssl, const unsigned char *peer_bpi4, size_t length,
                         const unsigned char *signature, size_t signature_length)
{
    if (!canonical_signature(signature, signature_length))
        return 0;
    unsigned char transcript[BP_TRANSCRIPT_SIZE];
    EVP_PKEY *p384 = prepare_transcript(ssl, 0, peer_bpi4, length, transcript);
    EVP_MD_CTX *context = EVP_MD_CTX_new();
    const int ok = p384 != NULL && context != NULL
        && EVP_DigestVerifyInit_ex(context, NULL, "SHA384", NULL, NULL, p384, NULL) == 1
        && EVP_DigestVerify(context, signature, signature_length, transcript, sizeof(transcript)) == 1;
    OPENSSL_cleanse(transcript, sizeof(transcript));
    EVP_MD_CTX_free(context);
    EVP_PKEY_free(p384);
    return ok;
}
