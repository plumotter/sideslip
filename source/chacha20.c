
#include "chacha20.h"

static unsigned int shroud_rotl32(unsigned int x, unsigned int n) {
    return (x << n) | (x >> (32u - n));
}

static void shroud_chacha_quarter(unsigned int *s, int a, int b, int c, int d) {
    s[a] = s[a] + s[b];
    s[d] = shroud_rotl32(s[d] ^ s[a], 16);
    s[c] = s[c] + s[d];
    s[b] = shroud_rotl32(s[b] ^ s[c], 12);
    s[a] = s[a] + s[b];
    s[d] = shroud_rotl32(s[d] ^ s[a], 8);
    s[c] = s[c] + s[d];
    s[b] = shroud_rotl32(s[b] ^ s[c], 7);
}

static void shroud_chacha_block(const unsigned char key[32], const unsigned char nonce[12],
                                unsigned int counter, unsigned char out[64]) {
    unsigned int s[16];
    unsigned int x[16];
    int i;
    int round;

    s[0] = 0x61707865u;
    s[1] = 0x3320646eu;
    s[2] = 0x79622d32u;
    s[3] = 0x6b206574u;
    for (i = 0; i < 8; i++)
        s[4 + i] = (unsigned int)key[4 * i] | ((unsigned int)key[4 * i + 1] << 8) |
                   ((unsigned int)key[4 * i + 2] << 16) | ((unsigned int)key[4 * i + 3] << 24);
    s[12] = counter;
    s[13] = (unsigned int)nonce[0] | ((unsigned int)nonce[1] << 8) |
            ((unsigned int)nonce[2] << 16) | ((unsigned int)nonce[3] << 24);
    s[14] = (unsigned int)nonce[4] | ((unsigned int)nonce[5] << 8) |
            ((unsigned int)nonce[6] << 16) | ((unsigned int)nonce[7] << 24);
    s[15] = (unsigned int)nonce[8] | ((unsigned int)nonce[9] << 8) |
            ((unsigned int)nonce[10] << 16) | ((unsigned int)nonce[11] << 24);

    for (i = 0; i < 16; i++)
        x[i] = s[i];
    for (round = 0; round < 10; round++) {
        shroud_chacha_quarter(x, 0, 4, 8, 12);
        shroud_chacha_quarter(x, 1, 5, 9, 13);
        shroud_chacha_quarter(x, 2, 6, 10, 14);
        shroud_chacha_quarter(x, 3, 7, 11, 15);
        shroud_chacha_quarter(x, 0, 5, 10, 15);
        shroud_chacha_quarter(x, 1, 6, 11, 12);
        shroud_chacha_quarter(x, 2, 7, 8, 13);
        shroud_chacha_quarter(x, 3, 4, 9, 14);
    }
    for (i = 0; i < 16; i++) {
        unsigned int v = x[i] + s[i];
        out[4 * i]     = (unsigned char)(v & 0xffu);
        out[4 * i + 1] = (unsigned char)((v >> 8) & 0xffu);
        out[4 * i + 2] = (unsigned char)((v >> 16) & 0xffu);
        out[4 * i + 3] = (unsigned char)((v >> 24) & 0xffu);
    }
}

void chacha20_xor(const unsigned char key[32], const unsigned char nonce[12],
                  unsigned char *data, size_t len) {
    unsigned char ks[64];
    unsigned int counter = 0;
    size_t off = 0;
    while (off < len) {
        size_t n = len - off;
        size_t i;
        if (n > 64)
            n = 64;
        shroud_chacha_block(key, nonce, counter, ks);
        for (i = 0; i < n; i++)
            data[off + i] ^= ks[i];
        off += n;
        counter++;
    }
}
