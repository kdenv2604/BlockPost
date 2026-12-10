/* SPDX-License-Identifier: MIT */
#include "wss-http.h"

#include <stdint.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    unsigned char rewritten[BP_WSS_MAX_HEADER];
    size_t rewritten_length = 0;
    if (size <= BP_WSS_MAX_HEADER) {
        (void)bp_wss_rewrite_request(data, size, "192.0.2.1", rewritten,
                                     sizeof(rewritten), &rewritten_length);
        (void)bp_wss_validate_response(data, size);
    }
    return 0;
}
