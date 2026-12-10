/* SPDX-License-Identifier: MIT */
#ifndef BLOCKPOST_TRANSPORT_QUIC_H
#define BLOCKPOST_TRANSPORT_QUIC_H

int bp_dial_quic(const char *address, const char *name, const char *client_certificate);
int bp_serve_quic(const char *address, const char *bridge, const char *certificate_file);

#endif
