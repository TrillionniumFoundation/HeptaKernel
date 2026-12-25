/* SPDX-License-Identifier: GPL-2.0-only */
#include <stdint.h>
typedef unsigned short u16;typedef unsigned long long u64;
#define TARGET_WIDTH 64
#define __force
#define noinline_for_stack __attribute__((noinline))
#define cpu_to_le16(x) ((u16)(x))
#include "parts.inc"
uint64_t reference(void *buf,uint64_t cap,uint64_t v,uint64_t mode){
 if(cap!=16||v>99999999||mode>1)return UINT64_C(1)<<63;
 char *p=buf;
 return mode==0?(uint64_t)(put_dec_trunc8(p,(unsigned)v)-p):(uint64_t)(put_dec_full8(p,(unsigned)v)-p);
}
