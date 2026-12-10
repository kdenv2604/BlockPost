/* SPDX-License-Identifier: MIT */

#include "inner-identity.h"
#include "tls-test-fixture.h"
#include "tls-profile.h"
#include "tls-cert-policy.h"

#include <stdbool.h>
#include <stdio.h>
#include <string.h>

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509v3.h>

int bp_test_tcp_stream(SSL_CTX *client, SSL_CTX *server, int truncate);
int bp_test_ca_bundles(X509 *pq_ca, X509 *classical_ca);

enum certificate_case {
    NORMAL_CERTIFICATE,
    MISSING_SAN,
    MISSING_EKU,
    WRONG_EKU,
    MIXED_CHAIN
};

struct test_case {
    const char *name;
    enum bp_tls_layer layer;
    int carrier_mtls;
    bool client_certificate;
    const char *client_groups;
    const char *client_ciphers;
    const char *client_alpn;
    enum certificate_case certificate;
    bool succeeds;
};

enum handshake_result {
    HANDSHAKE_ERROR = -1,
    HANDSHAKE_REJECTED = 0,
    HANDSHAKE_READY = 1,
    HANDSHAKE_PENDING = 2
};

static enum handshake_result advance_handshake(SSL *ssl)
{
    int result;
    int error;

    if (SSL_is_init_finished(ssl))
        return HANDSHAKE_READY;
    ERR_clear_error();
    result = SSL_do_handshake(ssl);
    if (result == 1)
        return HANDSHAKE_READY;
    error = SSL_get_error(ssl, result);
    if (error == SSL_ERROR_WANT_READ || error == SSL_ERROR_WANT_WRITE)
        return HANDSHAKE_PENDING;
    return error == SSL_ERROR_SSL ? HANDSHAKE_REJECTED : HANDSHAKE_ERROR;
}

static enum handshake_result handshake(SSL *client, SSL *server)
{
    unsigned int turn;
    enum handshake_result result;

    for (turn = 0; turn < 128; ++turn) {
        result = advance_handshake(client);
        if (result == HANDSHAKE_ERROR || result == HANDSHAKE_REJECTED)
            return result;
        result = advance_handshake(server);
        if (result == HANDSHAKE_ERROR || result == HANDSHAKE_REJECTED)
            return result;
        if (SSL_is_init_finished(client) && SSL_is_init_finished(server))
            return HANDSHAKE_READY;
    }
    return HANDSHAKE_ERROR;
}

static bool negotiated_profile(SSL *ssl, const struct test_case *test,
                               bool expect_peer_signature)
{
    const unsigned char *alpn = NULL;
    unsigned int alpn_length = 0;
    const char *group = SSL_get0_group_name(ssl);
    const char *peer_signature = NULL;
    const char *expected_alpn = "blockpost-inner-stream/3";

    if (test->layer == BP_TLS_INNER)
        expected_alpn = "blockpost-inner/4";
    else if (test->layer == BP_TLS_WSS)
        expected_alpn = "http/1.1";
    SSL_get0_alpn_selected(ssl, &alpn, &alpn_length);
    return bp_tls_check(ssl, test->layer, test->carrier_mtls) == 1 &&
           SSL_version(ssl) == TLS1_3_VERSION &&
           strcmp(SSL_get_cipher_name(ssl), "TLS_AES_256_GCM_SHA384") == 0 &&
           group != NULL && strcmp(group, "SecP384r1MLKEM1024") == 0 &&
           !SSL_session_reused(ssl) &&
           SSL_get_early_data_status(ssl) == SSL_EARLY_DATA_NOT_SENT &&
           alpn != NULL && alpn_length == strlen(expected_alpn) &&
           memcmp(alpn, expected_alpn, alpn_length) == 0 &&
           (!expect_peer_signature ||
            (SSL_ctrl(ssl, SSL_CTRL_GET_PEER_SIGNATURE_NAME, 0,
                      (void *)&peer_signature) == 1 &&
             peer_signature != NULL && strcmp(peer_signature, "mldsa87") == 0));
}

static bool run_case(const struct fixture *keys, const struct test_case *test)
{
    SSL_CTX *client_context = bp_tls_ctx_new(BP_TLS_CLIENT, test->layer, test->carrier_mtls);
    SSL_CTX *server_context = bp_tls_ctx_new(BP_TLS_SERVER, test->layer, test->carrier_mtls);
    SSL *client = NULL;
    SSL *server = NULL;
    BIO *client_io = NULL;
    BIO *server_io = NULL;
    enum handshake_result result;
    bool inner = test->layer == BP_TLS_INNER;
    X509 *server_certificate = keys->server_cert;
    X509 *server_ca = keys->ca_cert;
    bool passed = false;

    switch (test->certificate) {
    case NORMAL_CERTIFICATE:
        break;
    case MISSING_SAN:
        server_certificate = keys->no_san_cert;
        break;
    case MISSING_EKU:
        server_certificate = keys->no_eku_cert;
        break;
    case WRONG_EKU:
        server_certificate = keys->wrong_eku_cert;
        break;
    case MIXED_CHAIN:
        server_ca = keys->classical_ca_cert;
        break;
    }

    if (client_context == NULL || server_context == NULL)
        goto finished;
    if (inner) {
        if (bp_tls_install_inner_identity(server_context, keys->server_key) != 1 ||
            (test->client_certificate &&
             bp_tls_install_inner_identity(client_context, keys->client_key) != 1))
            goto finished;
    } else if (X509_STORE_add_cert(SSL_CTX_get_cert_store(client_context), server_ca) != 1 ||
               X509_STORE_add_cert(SSL_CTX_get_cert_store(server_context), keys->ca_cert) != 1 ||
               !load_identity(server_context, server_certificate, keys->server_key) ||
               (test->client_certificate &&
                !load_identity(client_context, keys->client_cert, keys->client_key))) {
        goto finished;
    }
    /* Let OpenSSL send the mixed chain while the server's TLS signature
       remains ML-DSA-87. This reaches the certificate verifier. */
    if (test->certificate == MIXED_CHAIN &&
        (SSL_CTX_set1_sigalgs_list(client_context, "mldsa87:ecdsa_secp384r1_sha384") != 1 ||
         SSL_CTX_add1_chain_cert(server_context, keys->cross_signed_ca_cert) != 1))
        goto finished;
    if (test->client_groups != NULL &&
        SSL_CTX_set1_groups_list(client_context, test->client_groups) != 1)
        goto finished;
    if (test->client_ciphers != NULL &&
        SSL_CTX_set_ciphersuites(client_context, test->client_ciphers) != 1)
        goto finished;
    if (test->client_alpn != NULL) {
        size_t length = strlen(test->client_alpn);
        unsigned char alpn[1 + 255];

        if (length > 255)
            goto finished;
        alpn[0] = (unsigned char)length;
        memcpy(alpn + 1, test->client_alpn, length);
        if (SSL_CTX_set_alpn_protos(client_context, length == 0 ? NULL : alpn,
                                    length == 0 ? 0 : (unsigned int)(length + 1)) != 0)
            goto finished;
    }

    client = SSL_new(client_context);
    server = SSL_new(server_context);
    if (client == NULL || server == NULL ||
        (!inner && bp_tls_cert_set_peer_name(client, "localhost", 0) != 1) ||
        BIO_new_bio_pair(&client_io, 0, &server_io, 0) != 1)
        goto finished;
    SSL_set_bio(client, client_io, client_io);
    SSL_set_bio(server, server_io, server_io);
    client_io = NULL;
    server_io = NULL;
    SSL_set_connect_state(client);
    SSL_set_accept_state(server);

    result = handshake(client, server);
    if (test->succeeds)
        passed = result == HANDSHAKE_READY &&
                 negotiated_profile(client, test, true) &&
                 negotiated_profile(server, test, test->client_certificate);
    else
        passed = result == HANDSHAKE_REJECTED &&
                 (test->certificate == NORMAL_CERTIFICATE ||
                  SSL_get_verify_result(client) != X509_V_OK);

finished:
    if (passed)
        printf("PASS %s%s\n", test->name, test->succeeds ?
               ": TLS 1.3, TLS_AES_256_GCM_SHA384, SecP384r1MLKEM1024, mldsa87" :
               ": incompatible handshake rejected");
    else
        fprintf(stderr, "FAIL %s (OpenSSL error %lu, verify result %ld)\n",
                test->name, ERR_peek_last_error(),
                client == NULL ? -1L : SSL_get_verify_result(client));
    BIO_free(client_io);
    BIO_free(server_io);
    SSL_free(client);
    SSL_free(server);
    SSL_CTX_free(client_context);
    SSL_CTX_free(server_context);
    ERR_clear_error();
    return passed;
}

static bool run_tcp_stream_cases(const struct fixture *keys)
{
    SSL_CTX *client = bp_tls_ctx_new(BP_TLS_CLIENT, BP_TLS_TCP, 0);
    SSL_CTX *server = bp_tls_ctx_new(BP_TLS_SERVER, BP_TLS_TCP, 0);
    bool passed = false;

    if (client != NULL && server != NULL &&
        X509_STORE_add_cert(SSL_CTX_get_cert_store(client), keys->ca_cert) == 1 &&
        load_identity(server, keys->server_cert, keys->server_key)) {
        bool half_close = bp_test_tcp_stream(client, server, 0) == 1;
        bool truncated = bp_test_tcp_stream(client, server, 1) == 1;
        passed = half_close && truncated;
    } else {
        fprintf(stderr, "Could not create the TLS/TCP stream fixture\n");
    }
    SSL_CTX_free(client);
    SSL_CTX_free(server);
    return passed;
}

static int write_carrier_fixture(const struct fixture *keys, char **paths)
{
    BIO *certificate = BIO_new_file(paths[0], "wb");
    BIO *private_key = BIO_new_file(paths[1], "wb");
    BIO *ca = BIO_new_file(paths[2], "wb");
    const int ok = certificate != NULL && private_key != NULL && ca != NULL
                   && PEM_write_bio_X509(certificate, keys->server_cert) == 1
                   && PEM_write_bio_PKCS8PrivateKey(private_key, keys->server_key,
                                                    NULL, NULL, 0, NULL, NULL) == 1
                   && PEM_write_bio_X509(ca, keys->ca_cert) == 1
                   && BIO_flush(certificate) == 1 && BIO_flush(private_key) == 1
                   && BIO_flush(ca) == 1;
    BIO_free(ca);
    BIO_free(private_key);
    BIO_free(certificate);
    return ok;
}

int main(int argc, char **argv)
{
    static const struct test_case cases[] = {
        {"outer TCP", BP_TLS_TCP, 0, false, NULL, NULL, NULL, NORMAL_CERTIFICATE, true},
        {"outer WSS", BP_TLS_WSS, 0, false, NULL, NULL, NULL, NORMAL_CERTIFICATE, true},
        {"inner mTLS", BP_TLS_INNER, 0, true, NULL, NULL, NULL, NORMAL_CERTIFICATE, true},
        {"outer TCP mTLS", BP_TLS_TCP, 1, true, NULL, NULL, NULL, NORMAL_CERTIFICATE, true},
        {"pure ML-KEM-1024", BP_TLS_TCP, 0, false, "MLKEM1024", NULL, NULL, NORMAL_CERTIFICATE, false},
        {"pure P-384", BP_TLS_TCP, 0, false, "secp384r1", NULL, NULL, NORMAL_CERTIFICATE, false},
        {"X25519/ML-KEM-768", BP_TLS_TCP, 0, false, "X25519MLKEM768", NULL, NULL, NORMAL_CERTIFICATE, false},
        {"AES-128-GCM", BP_TLS_TCP, 0, false, NULL, "TLS_AES_128_GCM_SHA256", NULL, NORMAL_CERTIFICATE, false},
        {"ChaCha20-Poly1305", BP_TLS_TCP, 0, false, NULL, "TLS_CHACHA20_POLY1305_SHA256", NULL, NORMAL_CERTIFICATE, false},
        {"missing inner client certificate", BP_TLS_INNER, 0, false, NULL, NULL, NULL, NORMAL_CERTIFICATE, false},
        {"missing carrier client certificate", BP_TLS_WSS, 1, false, NULL, NULL, NULL, NORMAL_CERTIFICATE, false},
        {"missing SAN", BP_TLS_TCP, 0, false, NULL, NULL, NULL, MISSING_SAN, false},
        {"missing server EKU", BP_TLS_TCP, 0, false, NULL, NULL, NULL, MISSING_EKU, false},
        {"wrong server EKU", BP_TLS_TCP, 0, false, NULL, NULL, NULL, WRONG_EKU, false},
        {"non-ML-DSA issuer in chain", BP_TLS_TCP, 0, false, NULL, NULL, NULL, MIXED_CHAIN, false},
        {"wrong ALPN", BP_TLS_TCP, 0, false, NULL, NULL, "blockpost-inner-stream/2", NORMAL_CERTIFICATE, false},
        {"missing ALPN", BP_TLS_WSS, 0, false, NULL, NULL, "", NORMAL_CERTIFICATE, false},
    };
    struct fixture keys = {0};
    size_t index;
    bool passed = true;

    if (OPENSSL_init_ssl(OPENSSL_INIT_NO_LOAD_CONFIG, NULL) != 1 || !make_fixture(&keys)) {
        fprintf(stderr, "Could not create ephemeral ML-DSA-87 identities (OpenSSL error %lu)\n",
                ERR_peek_last_error());
        free_fixture(&keys);
        return 1;
    }
    if (argc != 1) {
        const int ok = argc == 5 && strcmp(argv[1], "--carrier-fixture") == 0
                       && write_carrier_fixture(&keys, argv + 2);
        free_fixture(&keys);
        return ok ? 0 : 1;
    }
    for (index = 0; index < sizeof(cases) / sizeof(cases[0]); ++index) {
        if (!run_case(&keys, &cases[index]))
            passed = false;
    }
    if (!run_tcp_stream_cases(&keys))
        passed = false;
    if (bp_test_ca_bundles(keys.ca_cert, keys.classical_ca_cert) != 1)
        passed = false;
    free_fixture(&keys);
    return passed ? 0 : 1;
}
