// SPDX-License-Identifier: GPL-2.0-only
#include <stdint.h>
#include <stdbool.h>
#include <errno.h>
#include <assert.h>
#include <limits.h>
_Static_assert(sizeof(unsigned)==4 && EINVAL==22,"u32/errno profile");
#include "struct.inc"
#include "round.inc"
#include "round_alias.inc"
#include "count.inc"
#include "max.inc"
#include "get.inc"
#include "low.inc"
#include "high.inc"
#include "within.inc"
uint64_t original_value(unsigned op,unsigned min,unsigned low,unsigned high,unsigned step,unsigned query) {
    struct linear_range r={.min=min,.min_sel=low,.max_sel=high,.step=step};
    unsigned value=0xab123bcd;bool found=true;int status=0;
    if(op==0)return linear_range_values_in_range(query?&r:0);
    if(op==1)return linear_range_get_max_value(&r);
    if(op==2)status=linear_range_get_value(&r,query,&value);
    else if(op==3)status=linear_range_get_selector_low(&r,query,&value,&found);
    else if(op==4)status=linear_range_get_selector_high(&r,query,&value,&found);
    else {assert(op==5);linear_range_get_selector_within(&r,query,&value);return value;}
    if(status){assert(status==-EINVAL && value==0xab123bcd);if(op!=2)assert(!found);return 0;}
    return (1ULL<<32) | ((op!=2&&found)?(1ULL<<33):0) | value;
}
