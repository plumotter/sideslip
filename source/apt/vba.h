#ifndef SIDESLIP_APT_VBA_H
#define SIDESLIP_APT_VBA_H

#include "../syscalls.h"

void ss_vba_init(ctx_t* ctx, void* base, unsigned long long len);
void ss_vba_sleep(ctx_t* ctx, unsigned int ms);
void ss_vba_detach(void);

#endif
