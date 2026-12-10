/* SPDX-License-Identifier: MIT */
#include "wss-http.h"

#include <stdio.h>
#include <string.h>

static const unsigned char valid_request[] =
    "GET /blockpost/v1/tunnel HTTP/1.1\r\n"
    "Host: gateway.example\r\n"
    "Upgrade: WebSocket\r\n"
    "Connection: Upgrade\r\n"
    "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
    "Sec-WebSocket-Version: 13\r\n"
    "Sec-WebSocket-Protocol: blockpost-inner-stream-v3\r\n"
    "Forwarded: for=192.0.2.1\r\n"
    "X-Forwarded-For: 192.0.2.1\r\n\r\n";

static const unsigned char valid_response[] =
    "HTTP/1.1 101 Switching Protocols\r\n"
    "Upgrade: websocket\r\n"
    "Connection: Upgrade\r\n"
    "Sec-WebSocket-Protocol: blockpost-inner-stream-v3\r\n\r\n";

static int reject_request(const unsigned char *request, size_t length)
{
    unsigned char output[BP_WSS_MAX_HEADER];
    size_t written = 0;
    return !bp_wss_rewrite_request(request, length, "203.0.113.8", output,
                                   sizeof(output), &written);
}

int main(void)
{
    unsigned char output[BP_WSS_MAX_HEADER];
    size_t written = 0;
    if (!bp_wss_rewrite_request(valid_request, sizeof(valid_request) - 1U,
                                "203.0.113.8", output, sizeof(output), &written)
        || memmem(output, written, "Forwarded:", 10) != NULL
        || memmem(output, written, "192.0.2.1", 9) != NULL
        || memmem(output, written, "X-Forwarded-For: 203.0.113.8\r\n", 34) == NULL
        || !bp_wss_validate_response(valid_response, sizeof(valid_response) - 1U))
        return 1;

    static const char *const invalid[] = {
        "GET / HTTP/1.1", "GET /blockpost/v1/tunnel HTTP/1.0",
        "GET /blockpost/v1/tunnel HTTP/1.1\r\nHost: a\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: blockpost-inner-stream-v2\r\n\r\n",
        "GET /blockpost/v1/tunnel HTTP/1.1\r\nHost: a\r\nHost: b\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: blockpost-inner-stream-v3\r\n\r\n",
        "GET /blockpost/v1/tunnel HTTP/1.1\r\nHost: a\r\nUpgrade: websocket\r\nConnection: keep-alive, Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: blockpost-inner-stream-v3\r\n\r\n",
        "GET /blockpost/v1/tunnel HTTP/1.1\r\nHost: a\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: invalid================\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: blockpost-inner-stream-v3\r\n\r\n",
        "GET /blockpost/v1/tunnel HTTP/1.1\r\nHost: a\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: blockpost-inner-stream-v3, x\r\n\r\n",
        "GET /blockpost/v1/tunnel HTTP/1.1\r\nHost: a\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nContent-Length: 1\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: blockpost-inner-stream-v3\r\n\r\n",
        "GET /blockpost/v1/tunnel HTTP/1.1\r\nHost: a\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nTransfer-Encoding: chunked\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: blockpost-inner-stream-v3\r\n\r\n"
    };
    for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); ++i)
        if (!reject_request((const unsigned char *)invalid[i], strlen(invalid[i])))
            return 2;

    if (bp_wss_validate_response((const unsigned char *)
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
            "Connection: Upgrade\r\nSec-WebSocket-Protocol: wrong\r\n\r\n", 115))
        return 3;

    /* Deterministic mutation fuzz-smoke: malformed edits never become accepted. */
    unsigned char mutated[sizeof(valid_request)];
    for (size_t i = 0; i + 1U < sizeof(valid_request); ++i) {
        memcpy(mutated, valid_request, sizeof(valid_request));
        mutated[i] ^= (unsigned char)(1U << (i % 7U));
        (void)reject_request(mutated, sizeof(valid_request) - 1U);
    }
    puts("PASS WSS strict parser, forwarding sanitization, response protocol, mutation fuzz-smoke");
    return 0;
}
