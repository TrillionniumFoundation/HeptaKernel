// SPDX-License-Identifier: GPL-2.0-only
#include <stdint.h>
#include <stdlib.h>
#include <limits.h>
_Static_assert(sizeof(unsigned long)==8,"LP64");
uint64_t original_value(unsigned long scanned,unsigned long reclaimed) {
#include "original-arithmetic.inc"
    return pressure; // fixture observes the raw arithmetic before real debug/level logic
}
#ifdef UB_CONTROL
int main(int argc,char **argv) {
    if(argc!=3)return 2;
    volatile uint64_t result=original_value(strtoul(argv[1],0,0),strtoul(argv[2],0,0));
    return result==0?0:3;
}
#endif
