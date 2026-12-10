#ifndef SIDESLIP_APT_SPOOF_H
#define SIDESLIP_APT_SPOOF_H

#include "../syscalls.h"

int ss_spoof_init(ctx_t* ctx);
int ss_spoof_available(void);

#ifdef stackspoof

long ss_spoof_call(void* fn, void* a1, void* a2, void* a3, void* a4,
                   const void* const* tail, unsigned long long n_tail);

long ss_sp_NtAllocateVirtualMemory(void*, void**, unsigned long long, unsigned long long*, unsigned long, unsigned long);
long ss_sp_NtProtectVirtualMemory(void*, void**, unsigned long long*, unsigned long, unsigned long*);
long ss_sp_NtCreateFile(void**, unsigned long, void*, void*, unsigned long long*, unsigned long, unsigned long, unsigned long, unsigned long, void*, unsigned long);
long ss_sp_NtReadFile(void*, void*, void*, void*, void*, void*, unsigned long, void*, void*, long);
long ss_sp_NtCreateSection(void**, unsigned long, void*, unsigned long long*, unsigned long, unsigned long, void*);
long ss_sp_NtMapViewOfSection(void*, void*, void**, unsigned long long, unsigned long long, unsigned long long*, unsigned long long*, unsigned long*, unsigned long, unsigned long);

#define spoofed(NtX, ...) ss_sp_##NtX(__VA_ARGS__)

#else

#define spoofed(NtX, ...) sl_##NtX(__VA_ARGS__)

#endif

#endif
