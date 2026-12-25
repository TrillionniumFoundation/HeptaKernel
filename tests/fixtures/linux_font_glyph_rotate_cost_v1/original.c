// SPDX-License-Identifier: GPL-2.0-only
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#define EXPORT_SYMBOL_GPL(x)
#include "parts.inc"
uint64_t original_rotate(const void *input,uint64_t il,void *output,uint64_t ol,uint64_t meta){
 unsigned w=meta&255,h=(meta>>8)&255,mode=(meta>>16)&255;
 if(meta>>24||w>64||h>64||mode>2)return UINT64_C(1)<<63;
 unsigned ow=mode==1?w:h,oh=mode==1?h:w;
 uint64_t need=((w+7)/8)*h,out=((ow+7)/8)*oh;
 if(il!=need||ol!=out)return UINT64_C(1)<<63;
 if(mode==0)font_glyph_rotate_90(input,w,h,output);
 else if(mode==1)font_glyph_rotate_180(input,w,h,output);
 else font_glyph_rotate_270(input,w,h,output);
 return out;
}
