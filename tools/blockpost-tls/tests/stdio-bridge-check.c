/* SPDX-License-Identifier: MIT */
#include "stdio-bridge.h"

#include <stdio.h>
#include <string.h>

#ifdef _WIN32
#include <io.h>
#else
#include <unistd.h>
#endif

static const unsigned char expected_input[] = {0, 0x1a, '\r', '\n', 0x7f};
static const unsigned char response[] = {0x1a, '\r', '\n', 0, 'O', 'K'};

static int read_expected_header(void)
{
    static const unsigned char expected[] = {0, 0x1a};
    unsigned char received[sizeof(expected)];

    /* Читаем ровно заголовок, как и штатный ввод DER. */
    for (size_t i = 0; i < sizeof(received); ++i) {
#ifdef _WIN32
        if (_read(_fileno(stdin), received + i, 1) != 1)
#else
        if (read(STDIN_FILENO, received + i, 1) != 1)
#endif
            return 0;
    }
    return memcmp(received, expected, sizeof(expected)) == 0;
}

static int read_expected_input(bp_socket socket)
{
    unsigned char received[sizeof(expected_input) + 1U];
    size_t used = 0;
    uint64_t deadline = bp_net_deadline_after(5000U);

    for (;;) {
        size_t count = 0;
        enum bp_net_result result = bp_net_recv(socket, received + used,
                                              sizeof(received) - used, &count,
                                              NULL);
        if (result == BP_NET_EOF)
            return used == sizeof(expected_input) &&
                   memcmp(received, expected_input, used) == 0;
        if (result == BP_NET_AGAIN) {
            struct bp_net_watch watch = {socket, BP_NET_READ, 0};
            if (bp_net_wait(&watch, 1, deadline, NULL) != BP_NET_OK)
                return 0;
            continue;
        }
        if (result != BP_NET_OK || count == 0U)
            return 0;
        used += count;
        if (used > sizeof(expected_input))
            return 0;
    }
}

static int send_response(struct bp_stdio_bridge *bridge, bp_socket socket)
{
    return bp_net_send_full(socket, response, sizeof(response),
                           bp_net_deadline_after(5000U), NULL) == BP_NET_OK &&
           bp_stdio_bridge_close_authenticated_output(bridge);
}

static int fill_output(bp_socket socket)
{
    const unsigned char bytes[16384] = {0};
    for (unsigned turn = 0; turn < 256U; ++turn) {
        size_t sent = 0;
        const enum bp_net_result result = bp_net_send(socket, bytes, sizeof(bytes),
                                                     &sent, NULL);
        if (result == BP_NET_AGAIN)
            return 1;
        if (result != BP_NET_OK || sent == 0U)
            return 0;
    }
    return 0;
}

int main(int argc, char **argv)
{
    struct bp_stdio_bridge *bridge = NULL;
    bp_socket socket = BP_NET_INVALID_SOCKET;
    int passed = 0;

    if (argc != 2 || !bp_stdio_prepare() ||
        !read_expected_header() ||
        bp_net_init(NULL) != BP_NET_OK)
        return 2;
    if (!bp_stdio_bridge_start(&bridge, &socket, strcmp(argv[1], "carrier-eof") != 0))
        goto finished;
    if (strcmp(argv[1], "receive-first") == 0) {
        passed = send_response(bridge, socket) && read_expected_input(socket);
    } else if (strcmp(argv[1], "send-first") == 0 || strcmp(argv[1], "carrier-eof") == 0) {
        passed = read_expected_input(socket) && send_response(bridge, socket);
    } else if (strcmp(argv[1], "abort") == 0) {
        (void)bp_stdio_bridge_finish(bridge, 0);
        bridge = NULL;
        passed = 1;
    } else if (strcmp(argv[1], "abort-backpressure") == 0) {
        passed = fill_output(socket);
        (void)bp_stdio_bridge_finish(bridge, 0);
        bridge = NULL;
    }

finished:
    if (bridge != NULL)
        passed = bp_stdio_bridge_finish(bridge, passed);
    bp_net_cleanup();
    return passed ? 0 : 1;
}
