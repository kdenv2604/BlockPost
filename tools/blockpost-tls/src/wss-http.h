/* SPDX-License-Identifier: MIT */
#ifndef BLOCKPOST_WSS_HTTP_H
#define BLOCKPOST_WSS_HTTP_H

#include <stddef.h>

enum { BP_WSS_MAX_HEADER = 8192 };

/* Парсер намеренно принимает только один запрос Upgrade, нужный шлюзу.
 * Это ограничивает принимаемую грамматику и не добавляет HTTP-зависимость. */
int bp_wss_rewrite_request(const unsigned char *input, size_t length,
                           const char *remote_address,
                           unsigned char *output, size_t capacity, size_t *written);
int bp_wss_validate_response(const unsigned char *input, size_t length);

#endif
