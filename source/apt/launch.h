#ifndef SIDESLIP_APT_LAUNCH_H
#define SIDESLIP_APT_LAUNCH_H

#include "../syscalls.h"

int ss_launch(ctx_t* ctx, void* entry, void* arg, const char* mode);

#endif
