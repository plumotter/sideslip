#ifndef SIDESLIP_STOMP_H
#define SIDESLIP_STOMP_H

#include "syscalls.h"

int ss_stomp_run(ctx_t* ctx, const unsigned char* payload, size_t len);

int ss_map_image_backed(ctx_t* ctx, const WCHAR* fullpath, const WCHAR* dbgname,
                        size_t min_extra,
                        void** out_base, unsigned long long* out_size);

#endif
