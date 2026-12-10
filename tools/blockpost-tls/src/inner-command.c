/* SPDX-License-Identifier: MIT */
#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#endif

#include "dual-auth.h"
#include "dual-keys.h"
#include "inner-channel.h"
#include "inner-command.h"
#include "root-binding.h"
#include "stdio-bridge.h"
#include "transport-tcp.h"

#include <stdio.h>
#include <string.h>
#include <time.h>
#include <openssl/err.h>
#ifdef _WIN32
#include <io.h>
#endif

enum { BP_INNER_AUTH_TIMEOUT_MS = 5000 };

static void write_length(unsigned char *output, size_t length)
{
    output[0] = (unsigned char)(length >> 8);
    output[1] = (unsigned char)(length & 0xffU);
}

static size_t read_length(const unsigned char encoded[2])
{
    return (size_t)encoded[0] << 8 | encoded[1];
}

static void write_u64(unsigned char output[8], uint64_t value)
{
    for (size_t index = 0; index < 8; ++index)
        output[index] = (unsigned char)(value >> (56U - 8U * index));
}

static int read_exact(struct bp_tls_relay *relay, unsigned char *output, size_t length,
                       uint64_t deadline, int *native_error)
{
    while (length != 0) {
        size_t received = 0;
        if (bp_tls_relay_read_some(relay, output, length, &received, deadline,
                                    native_error) != BP_NET_OK
            || received == 0 || received > length)
            return 0;
        output += received;
        length -= received;
    }
    return 1;
}

static int exchange_authentication(struct bp_inner_channel *channel, struct bp_dual_keys *keys,
                                   unsigned char peer_identity[BP_BPI4_SIZE], int *native_error)
{
    unsigned char frame[2U + BP_BPI4_SIZE + 2U + BP_DUAL_AUTH_MAX_SIGNATURE_SIZE];
    unsigned char peer_signature[BP_DUAL_AUTH_MAX_SIGNATURE_SIZE];
    unsigned char length_field[2];
    size_t written = 0;
    size_t signature_size = 0;
    const size_t signature_offset = 2U + BP_BPI4_SIZE + 2U;

    if (!bp_bpi4_encode(keys->mldsa87, keys->p384, frame + 2U, BP_BPI4_SIZE, &written)
        || written != BP_BPI4_SIZE
        || !bp_dual_auth_sign(channel->ssl, frame + 2U, BP_BPI4_SIZE, keys->p384,
                              frame + signature_offset, BP_DUAL_AUTH_MAX_SIGNATURE_SIZE,
                              &signature_size)
        || signature_size == 0 || signature_size > BP_DUAL_AUTH_MAX_SIGNATURE_SIZE)
        return 0;
    write_length(frame, BP_BPI4_SIZE);
    write_length(frame + 2U + BP_BPI4_SIZE, signature_size);

    /* Обе стороны посылают короткий кадр до чтения ответа. Обмен идёт
     * внутри уже проверенного mTLS. Пользовательский stdin пока не читается. */
    const uint64_t deadline = bp_net_deadline_after(BP_INNER_AUTH_TIMEOUT_MS);
    if (bp_tls_relay_write_all(&channel->relay, frame, signature_offset + signature_size,
                               deadline, native_error) != BP_NET_OK
        || !read_exact(&channel->relay, length_field, sizeof(length_field), deadline, native_error)
        || read_length(length_field) != BP_BPI4_SIZE
        || !read_exact(&channel->relay, peer_identity, BP_BPI4_SIZE, deadline, native_error)
        || !read_exact(&channel->relay, length_field, sizeof(length_field), deadline, native_error))
        return 0;
    signature_size = read_length(length_field);
    return signature_size != 0 && signature_size <= sizeof(peer_signature)
        && read_exact(&channel->relay, peer_signature, signature_size, deadline, native_error)
        && bp_dual_auth_verify(channel->ssl, peer_identity, BP_BPI4_SIZE, peer_signature,
                               signature_size);
}

static int send_root_proof(struct bp_tls_relay *relay, const unsigned char *proof, size_t length,
                           uint64_t deadline, int *native_error)
{
    unsigned char header[2];
    write_length(header, length);
    return bp_tls_relay_write_all(relay, header, sizeof(header), deadline, native_error) == BP_NET_OK
        && (length == 0 || bp_tls_relay_write_all(relay, proof, length, deadline, native_error) == BP_NET_OK);
}

static int receive_root_proof(struct bp_tls_relay *relay, const unsigned char peer_identity[BP_BPI4_SIZE],
                              unsigned char claims[BP_ROOT_CLAIMS_SIZE], size_t *claims_length,
                              uint64_t deadline, int *native_error)
{
    unsigned char header[2];
    unsigned char proof[BP_ROOT_PROOF_SIZE];
    struct bp_root_binding_claims parsed;
    if (!read_exact(relay, header, sizeof(header), deadline, native_error))
        return 0;
    size_t length = read_length(header);
    if (length == 0)
        return 1;

    time_t now = time(NULL);
    if (length != sizeof(proof) || now <= 0
        || !read_exact(relay, proof, sizeof(proof), deadline, native_error)
        || !bp_root_binding_verify(proof, BP_ROOT_IDENTITY_SIZE, peer_identity, BP_BPI4_SIZE,
                                    proof + BP_ROOT_IDENTITY_SIZE, BP_ROOT_BINDING_SIZE,
                                    proof + BP_ROOT_IDENTITY_SIZE + BP_ROOT_BINDING_SIZE,
                                    BP_ROOT_SIGNATURE_SIZE, (uint64_t)now, 0, &parsed))
        return 0;

    memcpy(claims, proof, BP_ROOT_IDENTITY_SIZE);
    write_u64(claims + BP_ROOT_IDENTITY_SIZE, parsed.serial);
    write_u64(claims + BP_ROOT_IDENTITY_SIZE + 8, parsed.not_after);
    *claims_length = BP_ROOT_CLAIMS_SIZE;
    return 1;
}

int bp_auth_inner(enum bp_tls_role role, const char *bridge)
{
    struct bp_dual_keys keys = {0};
    struct bp_inner_channel channel = { .socket = BP_NET_INVALID_SOCKET };
    struct bp_stdio_bridge *pipes = NULL;
    bp_socket local = BP_NET_INVALID_SOCKET;
    unsigned char peer_identity[BP_BPI4_SIZE];
    unsigned char header[3] = {0};
    unsigned char own_proof[BP_ROOT_PROOF_SIZE];
    unsigned char peer_claims[BP_ROOT_CLAIMS_SIZE];
    size_t claims_length = 0;
    int native_error = 0;
    int reporting_ready = 0;
    int ok = 0;
#ifdef _WIN32
    const int input_fd = _fileno(stdin);
#else
    const int input_fd = fileno(stdin);
#endif

    if (!bp_dual_keys_read(input_fd, &keys)
        || !bp_identity_pipe_read_exact(input_fd, header, 2))
        goto finished;
    size_t own_proof_length = read_length(header);
    if ((own_proof_length != 0 && (own_proof_length != sizeof(own_proof)
            || !bp_identity_pipe_read_exact(input_fd, own_proof, own_proof_length)))
        || !bp_inner_channel_open_with_key(&channel, role, bridge, keys.mldsa87, &native_error)
        || !exchange_authentication(&channel, &keys, peer_identity, &native_error))
        goto finished;
    bp_dual_keys_clear(&keys);

    /* Порядок ролей исключает взаимную блокировку при записи больших подписей
     * в сокеты с маленькими буферами. Приложение ещё не получило доступ. */
    const uint64_t proof_deadline = bp_net_deadline_after(BP_INNER_AUTH_TIMEOUT_MS);
    if (role == BP_TLS_CLIENT && !send_root_proof(&channel.relay, own_proof, own_proof_length,
                                                proof_deadline, &native_error))
        goto finished;
    if (!receive_root_proof(&channel.relay, peer_identity, peer_claims, &claims_length,
                            proof_deadline, &native_error))
        goto finished;
    if (role == BP_TLS_SERVER && !send_root_proof(&channel.relay, own_proof, own_proof_length,
                                                proof_deadline, &native_error))
        goto finished;

    /* C# получает BPI4 и проверенные сведения BPR1 перед открытием маршрута. */
    header[0] = 0;
    write_length(header + 1U, sizeof(peer_identity));
    unsigned char claims_header[2];
    write_length(claims_header, claims_length);
    reporting_ready = 1;
    if (fwrite(header, 1, sizeof(header), stdout) != sizeof(header)
        || fwrite(peer_identity, 1, sizeof(peer_identity), stdout) != sizeof(peer_identity)
        || fwrite(claims_header, 1, sizeof(claims_header), stdout) != sizeof(claims_header)
        || (claims_length != 0 && fwrite(peer_claims, 1, claims_length, stdout) != claims_length)
        || fflush(stdout) != 0
        || !bp_stdio_bridge_start(&pipes, &local, 1))
        goto finished;
    const enum bp_net_result result = bp_tls_relay_run_with_output(
        &channel.relay, local, bp_stdio_bridge_close_authenticated_output, pipes, &native_error);
    ok = bp_stdio_bridge_finish(pipes, result == BP_NET_OK);

finished:
    if (!reporting_ready)
        (void)bp_write_transport_status(BP_TRANSPORT_REJECTED);
    if (!ok)
        fprintf(stderr, "BlockPost inner channel closed (TLS error %lu, socket error %d)\n",
                ERR_peek_last_error(), native_error);
    bp_dual_keys_clear(&keys);
    bp_inner_channel_close(&channel);
    return ok;
}
