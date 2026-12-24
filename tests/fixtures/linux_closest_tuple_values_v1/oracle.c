// SPDX-License-Identifier: GPL-2.0-only
#include <stdint.h>
#include <stdlib.h>
#include <limits.h>
_Static_assert(sizeof(long)==8,"LP64");
#include "ascending.inc"
#include "descending.inc"
uint64_t original_value(unsigned desc,unsigned n,long x,long a,long b,long c,long d){
    long vals[4]={a,b,c,d};
    return desc?find_closest_descending(x,vals,n):find_closest(x,vals,n);
}
#ifdef UB_CONTROL
int main(int argc,char **argv){
    if(argc!=5)return 2;
    volatile uint64_t z=original_value((unsigned)atoi(argv[1]),2,strtol(argv[2],0,0),strtol(argv[3],0,0),strtol(argv[4],0,0),0,0);
    return z?0:3;
}
#endif
