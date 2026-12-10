/* SPDX-License-Identifier: MIT */
#include "tls-profile.h"
#include "tls-cert-policy.h"

#include <limits.h>
#include <string.h>

static const char bp_cipher[] = "TLS_AES_256_GCM_SHA384";
static const char bp_group[] = "SecP384r1MLKEM1024";
static const char bp_signature[] = "mldsa87";

static const char *bp_alpn(enum bp_tls_layer layer)
{
    switch (layer) {
    case BP_TLS_TCP:
    case BP_TLS_QUIC:
        return "blockpost-inner-stream/3";
    case BP_TLS_WSS:
        return "http/1.1";
    case BP_TLS_INNER:
        return "blockpost-inner/4";
    }

    return NULL;
}

static int bp_select_alpn(SSL *ssl, const unsigned char **selected,
                          unsigned char *selected_length,
                          const unsigned char *offered,
                          unsigned int offered_length, void *argument)
{
    const char *expected = argument;
    const size_t expected_length = strlen(expected);
    (void)ssl;

    while (offered_length != 0U) {
        const unsigned char length = *offered++;
        --offered_length;
        if (length == 0U || length > offered_length)
            break;
        if (length == expected_length && memcmp(offered, expected, length) == 0) {
            *selected = offered;
            *selected_length = length;
            return SSL_TLSEXT_ERR_OK;
        }
        offered += length;
        offered_length -= length;
    }

    return SSL_TLSEXT_ERR_ALERT_FATAL;
}

static int bp_check_client_hello(SSL *ssl, int *alert, void *argument)
{
    const unsigned char *extension;
    size_t length;
    (void)argument;

    /* OpenSSL's ALPN selector is not called when the extension is absent. */
    if (SSL_client_hello_get0_ext(ssl,
            TLSEXT_TYPE_application_layer_protocol_negotiation,
            &extension, &length) != 1) {
        *alert = SSL_AD_NO_APPLICATION_PROTOCOL;
        return SSL_CLIENT_HELLO_ERROR;
    }
    if (SSL_client_hello_get0_ext(ssl, TLSEXT_TYPE_psk, &extension, &length) == 1
        || SSL_client_hello_get0_ext(ssl, TLSEXT_TYPE_early_data,
                                    &extension, &length) == 1) {
        *alert = SSL_AD_ILLEGAL_PARAMETER;
        return SSL_CLIENT_HELLO_ERROR;
    }
    return SSL_CLIENT_HELLO_SUCCESS;
}

SSL_CTX *bp_tls_ctx_new(enum bp_tls_role role, enum bp_tls_layer layer,
                        int require_carrier_client_certificate)
{
    const char *const protocol = bp_alpn(layer);
    const SSL_METHOD *method;
    SSL_CTX *context;

    if ((role != BP_TLS_CLIENT && role != BP_TLS_SERVER) || protocol == NULL
        || (require_carrier_client_certificate != 0
            && require_carrier_client_certificate != 1))
        return NULL;
    if (OPENSSL_init_ssl(OPENSSL_INIT_NO_LOAD_CONFIG, NULL) != 1)
        return NULL;

    if (layer == BP_TLS_QUIC)
        method = role == BP_TLS_CLIENT ? OSSL_QUIC_client_method()
                                       : OSSL_QUIC_server_method();
    else
        method = role == BP_TLS_CLIENT ? TLS_client_method() : TLS_server_method();
    context = SSL_CTX_new(method);
    if (context == NULL)
        return NULL;

    /* A QUIC context already limits its internal TLS handshake to TLS 1.3. */
    if ((layer != BP_TLS_QUIC
         && (SSL_CTX_set_min_proto_version(context, TLS1_3_VERSION) != 1
             || SSL_CTX_set_max_proto_version(context, TLS1_3_VERSION) != 1))
        || SSL_CTX_set_ciphersuites(context, bp_cipher) != 1
        || SSL_CTX_set1_groups_list(context, bp_group) != 1
        || SSL_CTX_set1_sigalgs_list(context, bp_signature) != 1
        || SSL_CTX_set1_client_sigalgs_list(context, bp_signature) != 1
        || SSL_CTX_set_num_tickets(context, 0) != 1
        || SSL_CTX_get_max_early_data(context) != 0U)
        goto failed;

    (void)SSL_CTX_set_options(context, SSL_OP_NO_TICKET);
    (void)SSL_CTX_clear_options(context, SSL_OP_ALLOW_NO_DHE_KEX);
    (void)SSL_CTX_set_session_cache_mode(context, SSL_SESS_CACHE_OFF);

    if (role == BP_TLS_CLIENT) {
        const size_t length = strlen(protocol);
        unsigned char alpn[1U + UCHAR_MAX];

        if (length == 0U || length > UCHAR_MAX)
            goto failed;
        alpn[0] = (unsigned char)length;
        memcpy(alpn + 1U, protocol, length);
        if (SSL_CTX_set_alpn_protos(context, alpn, (unsigned int)(length + 1U)) != 0)
            goto failed;
        SSL_CTX_set_verify(context, SSL_VERIFY_PEER, NULL);
    } else {
        /* The callback's argument is a string literal with static storage. */
        SSL_CTX_set_alpn_select_cb(context, bp_select_alpn, (void *)protocol);
        SSL_CTX_set_client_hello_cb(context, bp_check_client_hello, NULL);
        if (layer == BP_TLS_INNER || require_carrier_client_certificate != 0)
            SSL_CTX_set_verify(context,
                               SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT,
                               NULL);
    }

    if (!bp_tls_cert_install(context, layer))
        goto failed;
    return context;

failed:
    SSL_CTX_free(context);
    return NULL;
}

int bp_tls_check(SSL *ssl, enum bp_tls_layer layer,
                 int require_carrier_client_certificate)
{
    const char *const protocol = bp_alpn(layer);
    const SSL_SESSION *session;
    const SSL_CIPHER *cipher;
    const char *group;
    const unsigned char *alpn = NULL;
    unsigned int alpn_length = 0;
    int verify_peer;
    int require_peer;
    const X509 *peer;
    const char *signature = NULL;

    if (ssl == NULL || protocol == NULL
        || (require_carrier_client_certificate != 0
            && require_carrier_client_certificate != 1)
        || SSL_is_quic(ssl) != (layer == BP_TLS_QUIC)
        || SSL_is_init_finished(ssl) != 1)
        return 0;

    /* SSL_version() reports the transport version on a QUIC connection. */
    session = SSL_get0_session(ssl);
    if (session == NULL || SSL_SESSION_get_protocol_version(session) != TLS1_3_VERSION
        || SSL_session_reused(ssl) != 0
        || SSL_get_early_data_status(ssl) != SSL_EARLY_DATA_NOT_SENT)
        return 0;
    cipher = SSL_get_current_cipher(ssl);
    group = SSL_get0_group_name(ssl);
    if (cipher == NULL || strcmp(SSL_CIPHER_get_name(cipher), bp_cipher) != 0
        || group == NULL || strcmp(group, bp_group) != 0)
        return 0;
    SSL_get0_alpn_selected(ssl, &alpn, &alpn_length);
    if (alpn == NULL || alpn_length != strlen(protocol)
        || memcmp(alpn, protocol, alpn_length) != 0)
        return 0;

    verify_peer = (SSL_get_verify_mode(ssl) & SSL_VERIFY_PEER) != 0;
    require_peer = !SSL_is_server(ssl) || layer == BP_TLS_INNER
                   || require_carrier_client_certificate != 0;
    peer = SSL_get0_peer_certificate(ssl);
    if ((require_peer && (!verify_peer || peer == NULL))
        || (verify_peer && SSL_get_verify_result(ssl) != X509_V_OK))
        return 0;
    /* This is the public name macro's control with an explicit void pointer
       conversion. MSVC rejects the implicit nested-const conversion. */
    return peer == NULL
           || (bp_tls_cert_check_peer(ssl, layer)
               && SSL_ctrl(ssl, SSL_CTRL_GET_PEER_SIGNATURE_NAME, 0,
                           (void *)&signature) == 1
               && signature != NULL && strcmp(signature, bp_signature) == 0);
}
