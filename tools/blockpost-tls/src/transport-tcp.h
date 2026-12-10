/* SPDX-License-Identifier: MIT */
#ifndef BLOCKPOST_TRANSPORT_TCP_H
#define BLOCKPOST_TRANSPORT_TCP_H

#include "tls-profile.h"

enum bp_transport_status {
    BP_TRANSPORT_READY = 0,
    BP_TRANSPORT_UNAVAILABLE = 1,
    BP_TRANSPORT_REJECTED = 2
};

int bp_write_transport_status(enum bp_transport_status status);
int bp_dial_tcp(const char *address, const char *name);
int bp_dial_carrier_stream(const char *address, const char *name, enum bp_tls_layer layer);
int bp_serve_tcp(const char *address, const char *bridge, const char *certificate_file);

#endif
