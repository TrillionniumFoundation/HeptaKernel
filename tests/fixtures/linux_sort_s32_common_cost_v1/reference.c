// SPDX-License-Identifier: GPL-2.0-only
#include <stdint.h>
#include <string.h>
#include <linux/sort.h>
static int safe_cmp(const void*a,const void*b){int32_t x,y;memcpy(&x,a,4);memcpy(&y,b,4);return cmp_int(x,y);}
uint64_t native_linux_sort_s32_values_v1(void*a,uint64_t extent,uint64_t n){if(n<2)return 0;if(n>8192||extent>32768||extent<n*4)return UINT64_C(1)<<63;sort(a,n,4,safe_cmp,NULL);return 0;}
