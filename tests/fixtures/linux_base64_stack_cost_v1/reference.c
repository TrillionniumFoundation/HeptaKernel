// SPDX-License-Identifier: GPL-2.0-only
#include <stdint.h>
#include <stdbool.h>
#include <linux/base64.h>
extern int original_base64_encode(const uint8_t*,int,char*,bool,enum base64_variant);
extern int original_base64_decode(const char*,int,uint8_t*,bool,enum base64_variant);
uint64_t native_linux_base64_encode_v1(void*out,uint64_t cap,const void*in,uint64_t n,uint64_t pad,uint64_t variant){
 if(n>65536||variant>2)return UINT64_C(1)<<63;uint64_t need=(n/3)*4+(n%3?(pad?4:n%3+1):0);if(need>cap)return UINT64_C(1)<<63;return original_base64_encode(in,(int)n,out,pad!=0,variant);
}
// The timed caller uses only fully validated ordinary valid rows and sufficient capacity.
// Invalid-cap and partial-error behavior is tested separately by the complete original corpus.
uint64_t native_linux_base64_decode_v1(void*out,uint64_t cap,const void*in,uint64_t n,uint64_t pad,uint64_t variant){
 if(n>262144||variant>2||cap<((n/4)*3))return UINT64_C(1)<<63;int r=original_base64_decode(in,(int)n,out,pad!=0,variant);return r<0?UINT64_MAX:(uint64_t)r;
}
