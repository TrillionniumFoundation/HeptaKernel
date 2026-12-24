// SPDX-License-Identifier: GPL-2.0-only
// Original watermark minimum proposal on private copied scalar values only.
#include <stdint.h>
#include <stdbool.h>
_Static_assert(sizeof(unsigned long)==8 && sizeof(int)==4,"original x86-64 words");
#define BITS_PER_LONG 64
#ifndef __always_inline
#define __always_inline inline
#endif
#ifndef __attribute_const__
#define __attribute_const__ __attribute__((const))
#endif
#define CONFIG_PAGE_SHIFT 12
#define _AC(X,Y) X##Y
#include "page_size.inc"
#include "fls.inc"
#include "flsmacro.inc"
#include "int_sqrt.inc"
#include "clamp.inc"
#define clamp(x,lo,hi) ({int v=(x),l=(lo),h=(hi);__clamp(v,l,h);})
static unsigned long copied_free_pages;
static int min_free_kbytes;
static int user_min_free_kbytes=-1;
static bool warned;
static unsigned long nr_free_buffer_pages(void){return copied_free_pages;}
#define pr_warn_ratelimited(fmt,...) ((void)(fmt),warned=true)
#include "function.inc"
uint64_t original_proposal(uint64_t mode,uint64_t pages,uint64_t user,uint64_t current){
    copied_free_pages=pages;user_min_free_kbytes=(int)user;min_free_kbytes=(int)current;warned=false;
    calculate_min_free_kbytes();
    return mode==0?(uint64_t)min_free_kbytes:mode==1?(uint64_t)!warned:mode==2?(uint64_t)(uint32_t)int_sqrt((pages*(PAGE_SIZE>>10))*16):1;
}
uint64_t original_sqrt(uint64_t x){return int_sqrt(x);}
