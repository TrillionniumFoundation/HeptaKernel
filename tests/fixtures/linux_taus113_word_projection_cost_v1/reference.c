/* SPDX-License-Identifier: GPL-2.0-only */
#include <stdint.h>
#include <stddef.h>
#include <string.h>
typedef uint32_t u32;typedef uint8_t u8;
struct rnd_state {u32 s1,s2,s3,s4;};
#define BITS_PER_BYTE 8
#if ORDER == 0
static void put_word(u32 val,void *p){memcpy(p,&val,4);}
#else
static void put_word(u32 val,void *p){u8*b=p;for(unsigned i=0;i<4;i++)b[i]=(u8)(val>>(24-8*i));}
#endif
#define put_unaligned(v,p) put_word((v),(p))
#include "parts.inc"
/* Anonymous caller-supplied values; extent/word order only. */
uint64_t reference(uint64_t ab,uint64_t cd,void*output,uint64_t len,uint64_t order){
 if(len<16||len>4112||order!=ORDER)return UINT64_C(1)<<63;
 struct rnd_state s={(u32)ab,(u32)(ab>>32),(u32)cd,(u32)(cd>>32)};
 u8 *p=output;prandom_bytes_state(&s,p+16,len-16);
 u32 words[]={s.s1,s.s2,s.s3,s.s4};for(unsigned i=0;i<4;i++)for(unsigned j=0;j<4;j++)p[4*i+j]=(u8)(words[i]>>(8*j));return 0;
}
