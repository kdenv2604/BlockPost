/* SPDX-License-Identifier: MIT */
#ifndef BLOCKPOST_TLS_PROFILE_H
#define BLOCKPOST_TLS_PROFILE_H

#include <openssl/ssl.h>

enum bp_tls_role {
    BP_TLS_CLIENT,
    BP_TLS_SERVER
};

enum bp_tls_layer {
    BP_TLS_TCP,
    BP_TLS_WSS,
    BP_TLS_QUIC,
    BP_TLS_INNER
};

/* The caller supplies the identity, trust anchors and expected peer name.
   The carrier-certificate flag controls client authentication on outer servers.
   The inner server always requires a client certificate. */
SSL_CTX *bp_tls_ctx_new(enum bp_tls_role role, enum bp_tls_layer layer,
                        int require_carrier_client_certificate);

/* Call after completing the handshake, before admitting any application data.
   For QUIC, pass the connection object, not a stream object. */
int bp_tls_check(SSL *ssl, enum bp_tls_layer layer,
                 int require_carrier_client_certificate);

#endif
