/* SPDX-License-Identifier: MIT */
#ifndef BLOCKPOST_TEST_TLS_FIXTURE_H
#define BLOCKPOST_TEST_TLS_FIXTURE_H

#include <stdbool.h>
#include <openssl/ssl.h>

struct fixture {
    EVP_PKEY *ca_key;
    EVP_PKEY *server_key;
    EVP_PKEY *client_key;
    EVP_PKEY *classical_ca_key;
    X509 *ca_cert;
    X509 *server_cert;
    X509 *client_cert;
    X509 *no_san_cert;
    X509 *no_eku_cert;
    X509 *wrong_eku_cert;
    X509 *classical_ca_cert;
    X509 *cross_signed_ca_cert;
};

bool make_fixture(struct fixture *keys);
void free_fixture(struct fixture *keys);
bool load_identity(SSL_CTX *context, X509 *certificate, EVP_PKEY *key);

#endif
