// SPDX-License-Identifier: GPL-2.0-only
#include <stdint.h>
#include <stdlib.h>
#include <limits.h>
_Static_assert(sizeof(int)==4 && INT_MIN==(-INT_MAX-1),"i32 two's complement profile");
#include "struct.inc"
#include "count.inc"
#include "count_array.inc"
uint64_t original_value(unsigned lo0,unsigned hi0,unsigned lo1,unsigned hi1,int count) {
    struct linear_range copied[2]={{.min_sel=lo0,.max_sel=hi0},{.min_sel=lo1,.max_sel=hi1}};
    return linear_range_values_in_range_array(copied,count);
}
#ifdef UB_CONTROL
int main(int argc,char **argv) {
    if(argc!=5)return 2;
    volatile uint64_t r=original_value(strtoul(argv[1],0,0),strtoul(argv[2],0,0),strtoul(argv[3],0,0),strtoul(argv[4],0,0),2);
    return r?0:3;
}
#endif
