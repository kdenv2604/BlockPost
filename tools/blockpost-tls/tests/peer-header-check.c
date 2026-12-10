/* SPDX-License-Identifier: MIT */
#include "peer-header.h"

#include <stdio.h>
#include <string.h>

#ifdef _WIN32
#include <ws2tcpip.h>
#else
#include <netinet/in.h>
#endif

static int check(const char *label, const struct sockaddr *peer, bp_socklen_t peer_length,
                 const unsigned char expected[BP_PEER_HEADER_SIZE])
{
    unsigned char output[BP_PEER_HEADER_SIZE + 2];
    unsigned char untouched[BP_PEER_HEADER_SIZE];
    memset(output, 0xa5, sizeof(output));
    memset(untouched, 0xa5, sizeof(untouched));

    int result = bp_encode_peer_header(output + 1, peer, peer_length);
    int passed = result == (expected != NULL) && output[0] == 0xa5 &&
        output[sizeof(output) - 1] == 0xa5 &&
        memcmp(output + 1, expected != NULL ? expected : untouched, sizeof(untouched)) == 0;
    printf("%s: %s\n", label, passed ? "OK" : "FAIL");
    return passed;
}

int main(void)
{
    static const unsigned char loopback4[] = {127, 23, 45, 67};
    static const unsigned char loopback6[16] = { [15] = 1 };
    static const unsigned char mapped6[16] = {
        [10] = 0xff, [11] = 0xff, [12] = 127, [13] = 23, [14] = 45, [15] = 67
    };
    static const unsigned char expect4[BP_PEER_HEADER_SIZE] = {
        'B', 'P', 'I', '1', 4, 127, 23, 45, 67
    };
    static const unsigned char expect6[BP_PEER_HEADER_SIZE] = {
        'B', 'P', 'I', '1', 6, [20] = 1
    };
    struct sockaddr_in ipv4 = {0};
    struct sockaddr_in6 ipv6 = {0};
    struct sockaddr unknown = {0};
    const bp_socklen_t size4 = (bp_socklen_t)sizeof(ipv4);
    const bp_socklen_t size6 = (bp_socklen_t)sizeof(ipv6);
    const struct sockaddr *peer4 = (const struct sockaddr *)&ipv4;
    const struct sockaddr *peer6 = (const struct sockaddr *)&ipv6;

    ipv4.sin_family = AF_INET;
    ipv4.sin_port = 0x1234;
    ipv6.sin6_family = AF_INET6;
    ipv6.sin6_port = 0x5678;
    ipv6.sin6_scope_id = 9;
#if defined(__FreeBSD__) || defined(__DragonFly__) || defined(__NetBSD__) || defined(__OpenBSD__) || defined(__APPLE__)
    ipv4.sin_len = (unsigned char)sizeof(ipv4);
    ipv6.sin6_len = (unsigned char)sizeof(ipv6);
    unknown.sa_len = (unsigned char)sizeof(unknown);
#endif
    memcpy(&ipv4.sin_addr, loopback4, sizeof(loopback4));
    memcpy(&ipv6.sin6_addr, loopback6, sizeof(loopback6));
    int passed = check("IPv4: address bytes and zero padding, no port", peer4, size4, expect4);
    passed &= check("IPv6: all address bytes, no port or scope", peer6, size6, expect6);
    memcpy(&ipv6.sin6_addr, mapped6, sizeof(mapped6));
    passed &= check("IPv4-mapped IPv6: canonical IPv4", peer6, size6, expect4);

    passed &= check("null input", NULL, size4, NULL);
    passed &= check("unknown family", &unknown, (bp_socklen_t)sizeof(unknown), NULL);
    passed &= check("missing family", peer4, 0, NULL);
    passed &= check("short IPv4 address", peer4, size4 - 1, NULL);
    passed &= check("short IPv6 address", peer6, size6 - 1, NULL);
#ifdef _WIN32
    passed &= check("negative Winsock address length", peer4, -1, NULL);
#endif
#if defined(__FreeBSD__) || defined(__DragonFly__) || defined(__NetBSD__) || defined(__OpenBSD__) || defined(__APPLE__)
    ipv4.sin_len--;
    passed &= check("short embedded BSD address length", peer4, size4, NULL);
    ipv4.sin_len++;
#endif

    unsigned char multicast4[4] = {224, 0, 0, 1};
    unsigned char multicast6[16] = {0xff, 0x02, [15] = 1};
    memset(&ipv4.sin_addr, 0, sizeof(ipv4.sin_addr));
    memset(&ipv6.sin6_addr, 0, sizeof(ipv6.sin6_addr));
    passed &= check("unspecified IPv4", peer4, size4, NULL);
    passed &= check("unspecified IPv6", peer6, size6, NULL);
    memcpy(&ipv4.sin_addr, multicast4, sizeof(multicast4));
    memcpy(&ipv6.sin6_addr, multicast6, sizeof(multicast6));
    passed &= check("IPv4 multicast", peer4, size4, NULL);
    passed &= check("IPv6 multicast", peer6, size6, NULL);

    unsigned char invalid_mapped[16];
    memcpy(invalid_mapped, mapped6, sizeof(invalid_mapped));
    memset(invalid_mapped + 12, 0, 4);
    memcpy(&ipv6.sin6_addr, invalid_mapped, sizeof(invalid_mapped));
    passed &= check("mapped unspecified IPv4", peer6, size6, NULL);
    memcpy(invalid_mapped + 12, multicast4, sizeof(multicast4));
    memcpy(&ipv6.sin6_addr, invalid_mapped, sizeof(invalid_mapped));
    passed &= check("mapped IPv4 multicast", peer6, size6, NULL);
    return passed ? 0 : 1;
}
