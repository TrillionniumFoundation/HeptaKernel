// SPDX-License-Identifier: GPL-2.0-only
// Exact original VM statistic formulas over private copied values only.
#include <stdint.h>
_Static_assert(sizeof(unsigned long)==8 && sizeof(unsigned int)==4 && sizeof(int)==4,"original x86-64 integer widths");
#define CONFIG_PAGE_SHIFT 12
#ifndef __always_inline
#define __always_inline inline
#endif
#ifndef __attribute_const__
#define __attribute_const__ __attribute__((const))
#endif
#define CONCAT_INNER(a,b) a##b
#define CONCAT(a,b) CONCAT_INNER(a,b)
#define __UNIQUE_ID(prefix) CONCAT(prefix,__COUNTER__)
#include "cmp.inc"
#define min(x,y) __cmp_once(min,int,x,y)
#define max(x,y) __cmp_once(max,int,x,y)
#include "page_shift.inc"
#include "wm_enum.inc"
#include "fls.inc"
#include "fls_macro.inc"
struct zone {unsigned long _watermark[NR_WMARK],watermark_boost;long managed_pages;};
static unsigned int copied_cpus;
static unsigned int num_online_cpus(void){return copied_cpus;}
static long atomic_long_read(const long *p){return *p;}
#include "managed.inc"
#include "wmark.inc"
#include "min.inc"
#include "low.inc"
#include "normal.inc"
#include "pressure.inc"
uint64_t original_normal(uint64_t managed,uint64_t cpus){
    struct zone z={.managed_pages=(long)managed};copied_cpus=(unsigned int)cpus;
    return (uint64_t)calculate_normal_threshold(&z);
}
uint64_t original_pressure(uint64_t low,uint64_t minv,uint64_t boost,uint64_t cpus){
    struct zone z={._watermark={[WMARK_LOW]=low,[WMARK_MIN]=minv},.watermark_boost=boost};copied_cpus=(unsigned int)cpus;
    return (uint64_t)calculate_pressure_threshold(&z);
}
uint64_t original_fls(uint64_t value){return (uint64_t)fls((unsigned int)value);}
