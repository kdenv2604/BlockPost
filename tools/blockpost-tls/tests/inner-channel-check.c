/* SPDX-License-Identifier: MIT */
#include "inner-channel.h"
#include "stdio-bridge.h"
#include "transport-tcp.h"

#include <stdio.h>
#include <string.h>

#ifdef _WIN32
#include <io.h>
#else
#include <signal.h>
#include <unistd.h>
#endif

int main(int argc, char **argv)
{
    struct bp_inner_channel channel;
    struct bp_stdio_bridge *pipes = NULL;
    bp_socket local = BP_NET_INVALID_SOCKET;
    int native_error = 0;
    int ok = 0;
#ifdef _WIN32
    const int key_fd = _fileno(stdin);
#else
    const int key_fd = STDIN_FILENO;
    (void)signal(SIGPIPE, SIG_IGN);
#endif

    if (argc != 3 || (strcmp(argv[1], "server") != 0 && strcmp(argv[1], "client") != 0)
        || !bp_stdio_prepare()
        || OPENSSL_init_ssl(OPENSSL_INIT_NO_LOAD_CONFIG, NULL) != 1
        || bp_net_init(&native_error) != BP_NET_OK)
        return 1;

    const enum bp_tls_role role = strcmp(argv[1], "server") == 0 ? BP_TLS_SERVER : BP_TLS_CLIENT;
    if (bp_inner_channel_open(&channel, role, argv[2], key_fd, &native_error)) {
        /* Стенд использует только синтетические ключи и контролируемый AF_UNIX.
         * Рабочий auth-inner потребует подтверждённый BPI4 до выдачи готовности. */
        if (bp_write_transport_status(BP_TRANSPORT_READY)
            && bp_stdio_bridge_start(&pipes, &local, 1)) {
            const enum bp_net_result result = bp_tls_relay_run_with_output(
                &channel.relay, local, bp_stdio_bridge_close_authenticated_output,
                pipes, &native_error);
            ok = bp_stdio_bridge_finish(pipes, result == BP_NET_OK);
        }
        bp_inner_channel_close(&channel);
    } else {
        (void)bp_write_transport_status(BP_TRANSPORT_REJECTED);
    }
    bp_net_cleanup();
    return ok ? 0 : 1;
}
