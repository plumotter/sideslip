
#ifndef CHACHA20_H
#define CHACHA20_H

#include <stddef.h>

void chacha20_xor(const unsigned char key[32], const unsigned char nonce[12],
                  unsigned char *data, size_t len);

#endif
