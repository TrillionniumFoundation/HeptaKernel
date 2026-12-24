// SPDX-License-Identifier: GPL-2.0-only
#include <stdint.h>
#include <stdlib.h>
typedef int32_t __s32;
typedef int64_t __s64;
typedef uint32_t __u32;
typedef uint64_t __u64;
typedef uint8_t __u8;
#include "sign32.inc"
#include "sign64.inc"
uint64_t original32(uint64_t value,int index){return (uint64_t)(int64_t)sign_extend32((uint32_t)value,index);}
uint64_t original64(uint64_t value,int index){return (uint64_t)sign_extend64(value,index);}
#ifdef UB_CONTROL
int main(int argc,char **argv){
    if(argc!=3)return 2;
    unsigned width=(unsigned)strtoul(argv[1],0,0);int index=atoi(argv[2]);
    volatile uint64_t value=width==32?original32(1,index):original64(1,index);
    return value?0:3;
}
#endif
