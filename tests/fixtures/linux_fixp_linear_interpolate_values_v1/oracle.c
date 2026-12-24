// SPDX-License-Identifier: GPL-2.0-or-later
#include <stdint.h>
#include <stdlib.h>
#include <limits.h>
_Static_assert(sizeof(int)==4 && INT_MIN==(-INT_MAX-1),"i32 two's complement");
#include "original.inc"
uint64_t original_value(int x0,int y0,int x1,int y1,int x){
    return (1ULL<<32)|(uint32_t)fixp_linear_interpolate(x0,y0,x1,y1,x);
}
#ifdef UB_CONTROL
int main(int argc,char **argv){if(argc!=6)return 2;volatile uint64_t result=original_value(atoi(argv[1]),atoi(argv[2]),atoi(argv[3]),atoi(argv[4]),atoi(argv[5]));return result?0:3;}
#endif
