/* SPDX-License-Identifier: MIT */
#include "root-binding.h"
#include "dual-auth.h"

#include <string.h>

#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/params.h>

static const char root_algorithm[] = "SLH-DSA-SHAKE-256s";
static const unsigned char root_magic[] = { 'B', 'P', 'R', '1' };
static const unsigned char binding_magic[] = { 'B', 'P', 'B', '1' };

enum {
    BP_ROOT_PUBLIC_KEY_SIZE = 64,
    BP_ROOT_U64_SIZE = 8,
    BP_ROOT_FINGERPRINT_OFFSET = sizeof(binding_magic),
    BP_ROOT_SERIAL_OFFSET = BP_ROOT_FINGERPRINT_OFFSET + BP_ROOT_FINGERPRINT_SIZE,
    BP_ROOT_NOT_AFTER_OFFSET = BP_ROOT_SERIAL_OFFSET + BP_ROOT_U64_SIZE,
    BP_ROOT_BPI4_OFFSET = BP_ROOT_NOT_AFTER_OFFSET + BP_ROOT_U64_SIZE
};

_Static_assert(sizeof(root_magic) + BP_ROOT_PUBLIC_KEY_SIZE == BP_ROOT_IDENTITY_SIZE, "BPR1 size");
_Static_assert(BP_ROOT_BPI4_OFFSET + BP_BPI4_SIZE == BP_ROOT_BINDING_SIZE, "BPB1 size");

static void write_u64be(unsigned char *output, uint64_t value)
{
    for (size_t i = BP_ROOT_U64_SIZE; i > 0; --i) {
        output[i - 1] = (unsigned char)(value & UINT64_C(255));
        value >>= 8;
    }
}

static uint64_t read_u64be(const unsigned char *input)
{
    uint64_t value = 0;
    for (size_t i = 0; i < BP_ROOT_U64_SIZE; ++i)
        value = (value << 8) | input[i];
    return value;
}

int bp_root_identity_encode(const EVP_PKEY *root, unsigned char *output, size_t capacity)
{
    if (root == NULL || output == NULL || capacity < BP_ROOT_IDENTITY_SIZE
        || EVP_PKEY_is_a(root, root_algorithm) != 1)
        return 0;

    unsigned char public_key[BP_ROOT_PUBLIC_KEY_SIZE];
    size_t written = 0;
    if (EVP_PKEY_get_octet_string_param(root, OSSL_PKEY_PARAM_PUB_KEY, public_key,
                                        sizeof(public_key), &written) != 1
        || written != sizeof(public_key))
        return 0;
    memcpy(output, root_magic, sizeof(root_magic));
    memcpy(output + sizeof(root_magic), public_key, sizeof(public_key));
    return 1;
}

int bp_root_fingerprint(const unsigned char *root_identity, size_t length,
                         unsigned char *fingerprint, size_t capacity)
{
    if (root_identity == NULL || length != BP_ROOT_IDENTITY_SIZE || fingerprint == NULL
        || capacity < BP_ROOT_FINGERPRINT_SIZE
        || memcmp(root_identity, root_magic, sizeof(root_magic)) != 0)
        return 0;

    size_t written = 0;
    return EVP_Q_digest(NULL, "SHA384", NULL, root_identity, length, fingerprint, &written) == 1
        && written == BP_ROOT_FINGERPRINT_SIZE;
}

static int valid_bpi4(const unsigned char *bpi4, size_t length)
{
    EVP_PKEY *ml = NULL;
    EVP_PKEY *ec = NULL;
    const int ok = bp_bpi4_decode(bpi4, length, &ml, &ec);
    EVP_PKEY_free(ml);
    EVP_PKEY_free(ec);
    return ok;
}

static int valid_not_after(uint64_t value)
{
    return value != 0 && value <= INT64_MAX;
}

static EVP_PKEY *decode_root(const unsigned char *identity)
{
    unsigned char public_key[BP_ROOT_PUBLIC_KEY_SIZE];
    memcpy(public_key, identity + sizeof(root_magic), sizeof(public_key));
    OSSL_PARAM parameters[] = {
        OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PUB_KEY, public_key, sizeof(public_key)),
        OSSL_PARAM_END
    };
    EVP_PKEY *root = NULL;
    EVP_PKEY_CTX *context = EVP_PKEY_CTX_new_from_name(NULL, root_algorithm, NULL);
    const int ok = context != NULL && EVP_PKEY_fromdata_init(context) == 1
        && EVP_PKEY_fromdata(context, &root, EVP_PKEY_PUBLIC_KEY, parameters) == 1;
    EVP_PKEY_CTX_free(context);
    if (ok)
        return root;
    EVP_PKEY_free(root);
    return NULL;
}

static EVP_PKEY_CTX *binding_signature_context(EVP_PKEY *key, int signing)
{
    unsigned char domain[] = "BlockPost root binding v1";
    const OSSL_PARAM parameters[] = {
        OSSL_PARAM_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING, domain, sizeof(domain) - 1),
        OSSL_PARAM_END
    };
    EVP_PKEY_CTX *context = EVP_PKEY_CTX_new_from_pkey(NULL, key, NULL);
    EVP_SIGNATURE *algorithm = EVP_SIGNATURE_fetch(NULL, root_algorithm, NULL);
    /* В режиме сообщения OpenSSL использует Pure SLH-DSA и добавляет
     * разделение доменов FIPS 205. Внешний хеш сообщения не нужен. */
    const int ok = context != NULL && algorithm != NULL
        && (signing ? EVP_PKEY_sign_message_init(context, algorithm, parameters)
                    : EVP_PKEY_verify_message_init(context, algorithm, parameters)) == 1;
    EVP_SIGNATURE_free(algorithm);
    if (ok)
        return context;
    EVP_PKEY_CTX_free(context);
    return NULL;
}

int bp_root_binding_sign(EVP_PKEY *root, uint64_t serial, uint64_t not_after,
                          const unsigned char *bpi4, size_t bpi4_length,
                          unsigned char *binding, size_t binding_capacity,
                          unsigned char *signature, size_t signature_capacity)
{
    if (binding == NULL || binding_capacity < BP_ROOT_BINDING_SIZE
        || signature == NULL || signature_capacity < BP_ROOT_SIGNATURE_SIZE
        || !valid_not_after(not_after) || !valid_bpi4(bpi4, bpi4_length))
        return 0;

    unsigned char identity[BP_ROOT_IDENTITY_SIZE];
    unsigned char record[BP_ROOT_BINDING_SIZE];
    if (!bp_root_identity_encode(root, identity, sizeof(identity))
        || !bp_root_fingerprint(identity, sizeof(identity), record + BP_ROOT_FINGERPRINT_OFFSET,
                                BP_ROOT_FINGERPRINT_SIZE))
        return 0;
    memcpy(record, binding_magic, sizeof(binding_magic));
    write_u64be(record + BP_ROOT_SERIAL_OFFSET, serial);
    write_u64be(record + BP_ROOT_NOT_AFTER_OFFSET, not_after);
    memcpy(record + BP_ROOT_BPI4_OFFSET, bpi4, BP_BPI4_SIZE);

    EVP_PKEY_CTX *signing = binding_signature_context(root, 1);
    size_t written = BP_ROOT_SIGNATURE_SIZE;
    const int ok = signing != NULL && EVP_PKEY_sign(signing, signature, &written, record, sizeof(record)) == 1
        && written == BP_ROOT_SIGNATURE_SIZE;
    EVP_PKEY_CTX_free(signing);
    if (ok)
        memcpy(binding, record, sizeof(record));
    return ok;
}

int bp_root_binding_verify(const unsigned char *root_identity, size_t root_length,
                            const unsigned char *proven_bpi4, size_t bpi4_length,
                            const unsigned char *binding, size_t binding_length,
                            const unsigned char *signature, size_t signature_length,
                            uint64_t now, uint64_t minimum_serial,
                            struct bp_root_binding_claims *claims)
{
    if (claims == NULL)
        return 0;
    *claims = (struct bp_root_binding_claims) {0};
    if (binding == NULL || binding_length != BP_ROOT_BINDING_SIZE
        || signature == NULL || signature_length != BP_ROOT_SIGNATURE_SIZE
        || proven_bpi4 == NULL || bpi4_length != BP_BPI4_SIZE
        || memcmp(binding, binding_magic, sizeof(binding_magic)) != 0
        || CRYPTO_memcmp(binding + BP_ROOT_BPI4_OFFSET, proven_bpi4, BP_BPI4_SIZE) != 0)
        return 0;

    const uint64_t serial = read_u64be(binding + BP_ROOT_SERIAL_OFFSET);
    const uint64_t not_after = read_u64be(binding + BP_ROOT_NOT_AFTER_OFFSET);
    unsigned char fingerprint[BP_ROOT_FINGERPRINT_SIZE];
    if (serial < minimum_serial || !valid_not_after(not_after) || now >= not_after
        || !bp_root_fingerprint(root_identity, root_length, fingerprint, sizeof(fingerprint))
        || CRYPTO_memcmp(binding + BP_ROOT_FINGERPRINT_OFFSET, fingerprint, sizeof(fingerprint)) != 0
        || !valid_bpi4(proven_bpi4, bpi4_length))
        return 0;

    EVP_PKEY *root = decode_root(root_identity);
    if (root == NULL)
        return 0;
    EVP_PKEY_CTX *verifying = binding_signature_context(root, 0);
    const int ok = verifying != NULL
        && EVP_PKEY_verify(verifying, signature, signature_length, binding, binding_length) == 1;
    EVP_PKEY_CTX_free(verifying);
    EVP_PKEY_free(root);
    if (ok)
        *claims = (struct bp_root_binding_claims) { .serial = serial, .not_after = not_after };
    return ok;
}
