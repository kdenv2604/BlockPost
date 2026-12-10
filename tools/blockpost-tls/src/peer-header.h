/* SPDX-License-Identifier: MIT */
#ifndef BLOCKPOST_PEER_HEADER_H
#define BLOCKPOST_PEER_HEADER_H

#ifdef _WIN32
#include <winsock2.h>
typedef int bp_socklen_t;
#else
#include <sys/socket.h>
typedef socklen_t bp_socklen_t;
#endif

enum { BP_PEER_HEADER_SIZE = 21 };

/* Формирует BPI1 из адреса, полученного от accept или getpeername.
 * При недопустимом адресе возвращает 0 и оставляет выходной буфер прежним. */
int bp_encode_peer_header(unsigned char header[BP_PEER_HEADER_SIZE],
                          const struct sockaddr *peer, bp_socklen_t peer_length);

#endif
