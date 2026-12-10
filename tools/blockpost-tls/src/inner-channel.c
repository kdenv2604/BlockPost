/* SPDX-License-Identifier: MIT */
#include "inner-channel.h"
#include "identity-input.h"
#include "inner-identity.h"
#include "tls-cert-policy.h"

void bp_inner_channel_close(struct bp_inner_channel *channel)
{
    if (channel->attached)
        bp_tls_relay_cleanup(&channel->relay);
    SSL_free(channel->ssl);
    bp_net_close(channel->socket);
    *channel = (struct bp_inner_channel){ .socket = BP_NET_INVALID_SOCKET };
}

int bp_inner_channel_open_with_key(struct bp_inner_channel *channel, enum bp_tls_role role,
                                    const char *bridge, EVP_PKEY *identity, int *native_error)
{
    *channel = (struct bp_inner_channel){ .socket = BP_NET_INVALID_SOCKET };
    if (!bp_net_valid_unix_path(bridge))
        return 0;

    SSL_CTX *context = bp_tls_ctx_new(role, BP_TLS_INNER, 0);
    if (context == NULL)
        return 0;
    if (identity != NULL
        && bp_tls_install_inner_identity(context, identity)
        && bp_tls_cert_check_local(context, role, BP_TLS_INNER))
        channel->ssl = SSL_new(context);
    SSL_CTX_free(context);
    if (channel->ssl == NULL)
        return 0;

    if (role == BP_TLS_SERVER)
        SSL_set_accept_state(channel->ssl);
    else
        SSL_set_connect_state(channel->ssl);

    const uint64_t deadline = bp_net_deadline_after(5000);
    if (bp_net_connect_unix(bridge, deadline, &channel->socket, native_error) == BP_NET_OK) {
        bp_tls_stream_init(&channel->stream, channel->ssl, BP_TLS_INNER, 0);
        channel->attached = bp_tls_relay_attach(&channel->relay, &channel->stream,
                                               channel->socket, native_error) == BP_NET_OK;
        if (channel->attached
            && bp_tls_relay_handshake(&channel->relay, deadline, native_error) == BP_NET_OK)
            return 1;
    }

    bp_inner_channel_close(channel);
    return 0;
}

int bp_inner_channel_open(struct bp_inner_channel *channel, enum bp_tls_role role,
                           const char *bridge, int identity_fd, int *native_error)
{
    EVP_PKEY *identity = bp_read_mldsa87_identity(identity_fd);
    const int opened = bp_inner_channel_open_with_key(channel, role, bridge, identity,
                                                       native_error);
    EVP_PKEY_free(identity);
    return opened;
}
