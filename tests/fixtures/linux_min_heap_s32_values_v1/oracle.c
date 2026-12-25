// SPDX-License-Identifier: GPL-2.0-only
/* Exact original inline min/max heap on owned int32 arrays for differential replay. */
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include <linux/min_heap.h>

static bool less_min(const void *a,const void *b,void *args){(void)args;int32_t x,y;memcpy(&x,a,4);memcpy(&y,b,4);return x<y;}
static bool less_max(const void *a,const void *b,void *args){(void)args;int32_t x,y;memcpy(&x,a,4);memcpy(&y,b,4);return x>y;}
static struct min_heap_callbacks cb(unsigned mode){return (struct min_heap_callbacks){.less=mode?less_max:less_min,.swp=NULL};}
static min_heap_char make(void *data,uint64_t n,uint64_t cap){return (min_heap_char){.nr=n,.size=cap,.data=data};}
#define INVALID UINT64_C(0x8000000000000000)
uint64_t ref_heapify(void *data,uint64_t n,uint64_t cap,uint64_t mode)
{min_heap_char h=make(data,n,cap);struct min_heap_callbacks f=cb(mode);__min_heapify_all_inline(&h,4,&f,NULL);return h.nr;}
uint64_t ref_pop(void *data,uint64_t n,uint64_t cap,uint64_t mode)
{min_heap_char h=make(data,n,cap);struct min_heap_callbacks f=cb(mode);return __min_heap_pop_inline(&h,4,&f,NULL)?h.nr:INVALID;}
uint64_t ref_push(void *data,uint64_t n,uint64_t cap,uint64_t mode,uint64_t value)
{min_heap_char h=make(data,n,cap);struct min_heap_callbacks f=cb(mode);uint32_t x=value;return __min_heap_push_inline(&h,&x,4,&f,NULL)?h.nr:INVALID;}
uint64_t ref_pop_push(void *data,uint64_t n,uint64_t cap,uint64_t mode,uint64_t value)
{min_heap_char h=make(data,n,cap);struct min_heap_callbacks f=cb(mode);uint32_t x=value;__min_heap_pop_push_inline(&h,&x,4,&f,NULL);return h.nr;}
uint64_t ref_del(void *data,uint64_t n,uint64_t cap,uint64_t mode,uint64_t idx)
{min_heap_char h=make(data,n,cap);struct min_heap_callbacks f=cb(mode);return __min_heap_del_inline(&h,4,idx,&f,NULL)?h.nr:INVALID;}
