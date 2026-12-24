// SPDX-License-Identifier: GPL-2.0-only
#include <stdint.h>
#include <stdlib.h>
#include <limits.h>
_Static_assert(sizeof(unsigned long)==8,"LP64");
typedef uint64_t u64;
typedef uint32_t u32;
#include "div_u64_rem.inc"
#include "div_u64.inc"
#include "fixed.inc"
uint64_t original_value(u64 time,u64 period) {
    unsigned long pct;
#include "sample.inc"
    return pct; // observe the sample only, never compute or write running averages
}
#ifdef UB_CONTROL
int main(int argc,char **argv) {
    if(argc!=3)return 2;
    volatile uint64_t result=original_value(strtoul(argv[1],0,0),strtoul(argv[2],0,0));
    return result==0?0:3;
}
#endif
