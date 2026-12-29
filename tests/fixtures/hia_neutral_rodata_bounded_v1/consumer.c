// SPDX-License-Identifier: GPL-2.0-only
#include <stddef.h>
#include <stdint.h>
extern const unsigned char __ordinary_rodata[];
extern const unsigned char expected[];
extern const size_t count;
int main(void) {
    volatile const unsigned char *actual = __ordinary_rodata;
    for(size_t i=0;i<count;i++) if(actual[i]!=expected[i]) return 2;
    return 0;
}
