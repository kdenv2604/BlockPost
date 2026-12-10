/* SPDX-License-Identifier: MIT */
#ifndef BLOCKPOST_TRANSPORT_WSS_H
#define BLOCKPOST_TRANSPORT_WSS_H

int bp_dial_wss(const char *address, const char *name, const char *client_certificate);
int bp_serve_wss(const char *address, const char *bridge, const char *certificate_file);

#endif
