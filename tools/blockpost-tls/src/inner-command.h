/* SPDX-License-Identifier: MIT */
#ifndef BLOCKPOST_INNER_COMMAND_H
#define BLOCKPOST_INNER_COMMAND_H

#include "tls-profile.h"

int bp_auth_inner(enum bp_tls_role role, const char *bridge);

#endif
