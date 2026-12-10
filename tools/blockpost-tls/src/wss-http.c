/* SPDX-License-Identifier: MIT */
#include "wss-http.h"

#include <string.h>
#include <openssl/evp.h>
#include <openssl/crypto.h>

static int equal_ascii(const unsigned char *left, size_t length, const char *right)
{
    if (strlen(right) != length)
        return 0;
    for (size_t i = 0; i < length; ++i) {
        unsigned char actual = left[i];
        unsigned char expected = (unsigned char)right[i];
        if (actual >= 'A' && actual <= 'Z') actual = (unsigned char)(actual + ('a' - 'A'));
        if (expected >= 'A' && expected <= 'Z') expected = (unsigned char)(expected + ('a' - 'A'));
        if (actual != expected)
            return 0;
    }
    return 1;
}

static int equal_exact(const unsigned char *left, size_t length, const char *right)
{
    return strlen(right) == length && memcmp(left, right, length) == 0;
}

static int next_line(const unsigned char *input, size_t length, size_t *offset,
                     size_t *start, size_t *line_length)
{
    const size_t begin = *offset;
    size_t cursor = begin;
    while (cursor + 1U < length && !(input[cursor] == '\r' && input[cursor + 1U] == '\n')) {
        if (input[cursor] == '\r' || input[cursor] == '\n' || input[cursor] == 0)
            return 0;
        ++cursor;
    }
    if (cursor + 1U >= length)
        return 0;
    *start = begin;
    *line_length = cursor - begin;
    *offset = cursor + 2U;
    return 1;
}

static int is_token(unsigned char character)
{
    return (character >= '0' && character <= '9') || (character >= 'A' && character <= 'Z')
        || (character >= 'a' && character <= 'z') || strchr("!#$%&'*+-.^_`|~", character) != NULL;
}

static int trim_value(const unsigned char *line, size_t length,
                      const unsigned char **value, size_t *value_length)
{
    size_t colon = 0;
    while (colon < length && line[colon] != ':') {
        if (!is_token(line[colon]))
            return 0;
        ++colon;
    }
    if (colon == 0 || colon == length)
        return 0;
    size_t begin = colon + 1U;
    size_t end = length;
    while (begin < end && (line[begin] == ' ' || line[begin] == '\t'))
        ++begin;
    while (end > begin && (line[end - 1U] == ' ' || line[end - 1U] == '\t'))
        --end;
    for (size_t i = begin; i < end; ++i) {
        if ((line[i] < 0x20U && line[i] != '\t') || line[i] == 0x7fU)
            return 0;
    }
    *value = line + begin;
    *value_length = end - begin;
    return 1;
}

static int contains_upgrade_token(const unsigned char *value, size_t length)
{
    size_t offset = 0;
    while (offset < length) {
        size_t end = offset;
        while (end < length && value[end] != ',')
            ++end;
        size_t begin = offset;
        while (begin < end && (value[begin] == ' ' || value[begin] == '\t'))
            ++begin;
        while (end > begin && (value[end - 1U] == ' ' || value[end - 1U] == '\t'))
            --end;
        if (equal_ascii(value + begin, end - begin, "upgrade"))
            return 1;
        offset = end < length ? end + 1U : length;
    }
    return 0;
}

static int valid_websocket_key(const unsigned char *value, size_t length)
{
    unsigned char decoded[18];
    if (length != 24U || value[22] != '=' || value[23] != '=')
        return 0;
    for (size_t i = 0; i < 22U; ++i) {
        const unsigned char c = value[i];
        if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
              || (c >= '0' && c <= '9') || c == '+' || c == '/'))
            return 0;
    }
    const int decoded_length = EVP_DecodeBlock(decoded, value, (int)length);
    OPENSSL_cleanse(decoded, sizeof(decoded));
    return decoded_length == 18;
}

int bp_wss_rewrite_request(const unsigned char *input, size_t length,
                           const char *remote_address,
                           unsigned char *output, size_t capacity, size_t *written)
{
    static const char request_line[] = "GET /blockpost/v1/tunnel HTTP/1.1";
    static const char protocol[] = "blockpost-inner-stream-v3";
    size_t offset = 0, start = 0, line_length = 0, output_length = 0;
    unsigned host = 0, upgrade = 0, connection = 0, version = 0, key = 0;
    unsigned subprotocol = 0, content_length = 0, transfer_encoding = 0;
    int connection_has_upgrade = 0;

    if (written != NULL)
        *written = 0;
    if (input == NULL || remote_address == NULL || output == NULL || written == NULL
        || length == 0 || length > BP_WSS_MAX_HEADER || capacity > BP_WSS_MAX_HEADER)
        return 0;
    if (!next_line(input, length, &offset, &start, &line_length)
        || !equal_exact(input + start, line_length, request_line))
        return 0;

    const size_t request_end = offset;
    for (;;) {
        if (!next_line(input, length, &offset, &start, &line_length))
            return 0;
        if (line_length == 0)
            break;
        const unsigned char *line = input + start;
        const unsigned char *value = NULL;
        size_t value_length = 0;
        if (!trim_value(line, line_length, &value, &value_length))
            return 0;
        size_t colon = 0;
        while (colon < line_length && line[colon] != ':') ++colon;

        if (equal_ascii(line, colon, "host")) {
            if (++host != 1 || value_length == 0)
                return 0;
        } else if (equal_ascii(line, colon, "upgrade")) {
            if (++upgrade != 1 || !equal_ascii(value, value_length, "websocket"))
                return 0;
        } else if (equal_ascii(line, colon, "connection")) {
            if (++connection != 1)
                return 0;
            connection_has_upgrade = equal_ascii(value, value_length, "upgrade");
        } else if (equal_ascii(line, colon, "sec-websocket-version")) {
            if (++version != 1 || !equal_exact(value, value_length, "13"))
                return 0;
        } else if (equal_ascii(line, colon, "sec-websocket-key")) {
            if (++key != 1 || !valid_websocket_key(value, value_length))
                return 0;
        } else if (equal_ascii(line, colon, "sec-websocket-protocol")) {
            if (++subprotocol != 1 || !equal_exact(value, value_length, protocol))
                return 0;
        } else if (equal_ascii(line, colon, "content-length")) {
            if (++content_length != 1 || !equal_exact(value, value_length, "0"))
                return 0;
        } else if (equal_ascii(line, colon, "transfer-encoding")
                   || equal_ascii(line, colon, "expect")) {
            ++transfer_encoding;
        }
    }
    if (offset != length || host != 1 || upgrade != 1 || connection != 1
        || !connection_has_upgrade || version != 1 || key != 1 || subprotocol != 1
        || transfer_encoding != 0)
        return 0;

    /* Forward only the exact validated request; discard client forwarding claims. */
    if (request_end > capacity)
        return 0;
    memcpy(output, input, request_end);
    output_length = request_end;
    offset = request_end;
    for (;;) {
        if (!next_line(input, length, &offset, &start, &line_length))
            return 0;
        if (line_length == 0)
            break;
        size_t colon = 0;
        while (colon < line_length && input[start + colon] != ':') ++colon;
        if (equal_ascii(input + start, colon, "forwarded")
            || equal_ascii(input + start, colon, "x-forwarded-for"))
            continue;
        if (line_length + 2U > capacity - output_length)
            return 0;
        memcpy(output + output_length, input + start, line_length + 2U);
        output_length += line_length + 2U;
    }

    const size_t address_length = strlen(remote_address);
    static const char prefix[] = "X-Forwarded-For: ";
    if (address_length == 0 || address_length > 64U
        || sizeof(prefix) - 1U + address_length + 4U > capacity - output_length)
        return 0;
    memcpy(output + output_length, prefix, sizeof(prefix) - 1U);
    output_length += sizeof(prefix) - 1U;
    memcpy(output + output_length, remote_address, address_length);
    output_length += address_length;
    memcpy(output + output_length, "\r\n\r\n", 4);
    output_length += 4U;
    *written = output_length;
    return 1;
}

int bp_wss_validate_response(const unsigned char *input, size_t length)
{
    static const char status_line[] = "HTTP/1.1 101 Switching Protocols";
    static const char protocol[] = "blockpost-inner-stream-v3";
    size_t offset = 0, start = 0, line_length = 0;
    unsigned upgrade = 0, connection = 0, subprotocol = 0;
    int connection_has_upgrade = 0;

    if (input == NULL || length == 0 || length > BP_WSS_MAX_HEADER
        || !next_line(input, length, &offset, &start, &line_length)
        || !equal_exact(input + start, line_length, status_line))
        return 0;
    for (;;) {
        if (!next_line(input, length, &offset, &start, &line_length))
            return 0;
        if (line_length == 0)
            break;
        const unsigned char *line = input + start;
        const unsigned char *value = NULL;
        size_t value_length = 0;
        if (!trim_value(line, line_length, &value, &value_length))
            return 0;
        size_t colon = 0;
        while (colon < line_length && line[colon] != ':') ++colon;
        if (equal_ascii(line, colon, "upgrade")) {
            if (++upgrade != 1 || !equal_ascii(value, value_length, "websocket"))
                return 0;
        } else if (equal_ascii(line, colon, "connection")) {
            if (++connection != 1)
                return 0;
            connection_has_upgrade = contains_upgrade_token(value, value_length);
        } else if (equal_ascii(line, colon, "sec-websocket-protocol")) {
            if (++subprotocol != 1 || !equal_exact(value, value_length, protocol))
                return 0;
        }
    }
    return offset == length && upgrade == 1 && connection == 1
        && connection_has_upgrade && subprotocol == 1;
}
