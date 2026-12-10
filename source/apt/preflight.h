#ifndef SIDESLIP_APT_PREFLIGHT_H
#define SIDESLIP_APT_PREFLIGHT_H

#include "../syscalls.h"

int ss_stub_len(void* g);

int ss_stub_is_pristine(void* fn);

int ss_preflight(ctx_t* ctx);

extern int g_apt_disable_optional;

#endif
