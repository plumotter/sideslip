
#include "indirect.h"

#ifdef dbg_on
#define dbg(m) ss_dbg(m)
#else
#define dbg(m) ((void)0)
#endif

extern void* volatile sl_gadget_indirect;

static int g_indirect_ok;

#ifdef dbg_on

static void dbg_gadget(const char* tag, void* addr) {
    static const char hex[] = "0123456789abcdef";
    const unsigned char* b = (const unsigned char*)&addr;
    char out[40];
    int i = 0;
    int j;
    while (*tag && i < 20)
        out[i++] = *tag++;
    out[i++] = ' ';
    for (j = 7; j >= 0; j--) {
        out[i++] = hex[b[j] >> 4];
        out[i++] = hex[b[j] & 15];
    }
    out[i] = 0;
    dbg(out);
}
#else
#define dbg_gadget(tag, addr) ((void)(addr))
#endif

#ifdef indirect

static void* ss_find_syscall_ret(ctx_t* ctx) {
    unsigned char* base = (unsigned char*)ctx->ntdll;
    IMAGE_DOS_HEADER* dos;
    IMAGE_NT_HEADERS* nt;
    IMAGE_SECTION_HEADER* sec;
    size_t image, tbl;
    WORD nsec, i;

    if (!base)
        return 0;
    dos = (IMAGE_DOS_HEADER*)base;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE)
        return 0;

    if (dos->e_lfanew <= 0 || dos->e_lfanew >= 0x1000)
        return 0;
    nt = (IMAGE_NT_HEADERS*)(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE)
        return 0;
    image = nt->OptionalHeader.SizeOfImage;
    if (!image)
        return 0;
    sec = (IMAGE_SECTION_HEADER*)((unsigned char*)&nt->OptionalHeader +
                                  nt->FileHeader.SizeOfOptionalHeader);
    nsec = nt->FileHeader.NumberOfSections;
    tbl = (size_t)((unsigned char*)sec - base);
    if (nsec > 96 || tbl >= image || (size_t)nsec * 40 > image - tbl)
        return 0;
    for (i = 0; i < nsec; i++) {
        unsigned char* s;
        size_t start = sec[i].VirtualAddress;
        size_t end = image;

        size_t len = sec[i].Misc.VirtualSize ? sec[i].Misc.VirtualSize
                                             : sec[i].SizeOfRawData;
        size_t j;
        if (!(sec[i].Characteristics & IMAGE_SCN_MEM_EXECUTE))
            continue;
        if (start >= image)
            continue;

        if (i + 1 < nsec && sec[i + 1].VirtualAddress > start &&
            sec[i + 1].VirtualAddress < end)
            end = sec[i + 1].VirtualAddress;
        if (len > end - start)
            len = end - start;
        s = base + start;
        for (j = 0; j + 3 <= len; j++) {
            if (s[j] == 0x0F && s[j + 1] == 0x05 && s[j + 2] == 0xC3) {

                size_t k, lo = (j >= 48) ? j - 48 : 0;
                for (k = lo; k + 3 <= j; k++)
                    if (s[k] == 0x4C && s[k + 1] == 0x8B && s[k + 2] == 0xD1)
                        return s + j;
            }
        }
    }
    return 0;
}
#endif

int ss_indirect_install(ctx_t* ctx) {
#ifdef indirect
    void* gadget;
    if (g_indirect_ok)
        return 0;
    gadget = ctx ? ss_find_syscall_ret(ctx) : 0;
    if (!gadget) {
        dbg("indirect_inline_fallback");
        g_indirect_ok = 0;
        return 1;
    }

    sl_gadget_indirect = gadget;
    g_indirect_ok = 1;
    dbg_gadget("indirect_on", gadget);
    return 0;
#else
    (void)ctx;
    g_indirect_ok = 0;
    return 1;
#endif
}

int ss_indirect_available(void) {
    return g_indirect_ok;
}
