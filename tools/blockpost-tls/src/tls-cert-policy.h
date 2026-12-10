/* SPDX-License-Identifier: MIT */
#ifndef BLOCKPOST_TLS_CERT_POLICY_H
#define BLOCKPOST_TLS_CERT_POLICY_H

#include "tls-profile.h"

/* Install this policy before creating connections from the context. */
int bp_tls_cert_install(SSL_CTX *context, enum bp_tls_layer layer);

int bp_tls_cert_absolute_path(const char *path);

/* Replaces the context trust store only after the entire bundle is verified. */
int bp_tls_cert_load_ca_file(SSL_CTX *context, const char *absolute_path);

/* Configure an outer client before connecting. The last flag permits a
   single self-signed leaf for an IP SAN when no CA file is configured. */
int bp_tls_cert_set_peer_name(SSL *ssl, const char *name, int allow_self_signed_ip);

int bp_tls_cert_check_local(SSL_CTX *context, enum bp_tls_role role,
                            enum bp_tls_layer layer);
int bp_tls_cert_check_peer(SSL *ssl, enum bp_tls_layer layer);

#endif
