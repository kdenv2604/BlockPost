/* SPDX-License-Identifier: MIT */
#include "peer-header.h"

#include <stddef.h>
#include <string.h>

#ifdef _WIN32
#include <ws2tcpip.h>
#else
#include <netinet/in.h>
#endif

int bp_encode_peer_header(unsigned char header[BP_PEER_HEADER_SIZE],
                          const struct sockaddr *peer, bp_socklen_t peer_length)
{
    static const unsigned char mapped_prefix[12] = { [10] = 0xff, [11] = 0xff };
    static const unsigned char unspecified[16] = {0};
    const unsigned char *source = (const unsigned char *)peer;
    struct sockaddr address_family;
    const size_t family_offset = offsetof(struct sockaddr, sa_family);
    unsigned char address[16];
    const unsigned char *ip = address;
    size_t address_offset;
    size_t required_length;
    size_t ip_length;

#ifdef _WIN32
    if (peer_length < 0) {
        return 0;
    }
#endif
    if (header == NULL || peer == NULL ||
        (size_t)peer_length < family_offset + sizeof(address_family.sa_family)) {
        return 0;
    }

    /* В BSD перед sa_family расположен sa_len. Смещения полей берём из ABI ОС. */
    memcpy(&address_family.sa_family, source + family_offset, sizeof(address_family.sa_family));
    if (address_family.sa_family == AF_INET) {
        required_length = sizeof(struct sockaddr_in);
        address_offset = offsetof(struct sockaddr_in, sin_addr);
        ip_length = 4;
    } else if (address_family.sa_family == AF_INET6) {
        required_length = sizeof(struct sockaddr_in6);
        address_offset = offsetof(struct sockaddr_in6, sin6_addr);
        ip_length = 16;
    } else {
        return 0;
    }
    if ((size_t)peer_length < required_length) {
        return 0;
    }
#if defined(__FreeBSD__) || defined(__DragonFly__) || defined(__NetBSD__) || defined(__OpenBSD__) || defined(__APPLE__)
    size_t bsd_length = source[offsetof(struct sockaddr, sa_len)];
    if (bsd_length < required_length || bsd_length > (size_t)peer_length) {
        return 0;
    }
#endif

    /* Байтам IPv4 внутри mapped-адреса применяются те же правила, что и обычному IPv4. */
    memcpy(address, source + address_offset, ip_length);
    if (ip_length == 16 && memcmp(address, mapped_prefix, sizeof(mapped_prefix)) == 0) {
        ip += sizeof(mapped_prefix);
        ip_length = 4;
    }
    if (memcmp(ip, unspecified, ip_length) == 0 ||
        (ip_length == 4 && (ip[0] & 0xf0) == 0xe0) ||
        (ip_length == 16 && ip[0] == 0xff)) {
        return 0;
    }

    memcpy(header, "BPI1", 4);
    header[4] = ip_length == 4 ? 4 : 6;
    memcpy(header + 5, ip, ip_length);
    memset(header + 5 + ip_length, 0, sizeof(address) - ip_length);
    return 1;
}
