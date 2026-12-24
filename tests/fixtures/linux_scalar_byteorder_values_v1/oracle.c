// SPDX-License-Identifier: GPL-2.0 WITH Linux-syscall-note
#include <stdint.h>
#include <assert.h>
typedef uint16_t __u16;typedef uint32_t __u32;typedef uint64_t __u64;
typedef __u16 __le16;typedef __u32 __le32;typedef __u64 __le64;
typedef __u16 __be16;typedef __u32 __be32;typedef __u64 __be64;
#define __force
#ifndef __attribute_const__
#define __attribute_const__ __attribute__((const))
#endif
#include "constant.inc"
#include "fallback.inc"
#include "public.inc"
#if PROFILE_BE
#include "big.inc"
#else
#include "little.inc"
#endif
uint64_t original_value(unsigned width,unsigned target,unsigned path,uint64_t v){
    assert(target<2 && path<4);
    switch(width){
    case 16:
        if(target==0){
            switch(path){case 0:return __cpu_to_le16(v);case 1:return __le16_to_cpu(v);case 2:return __constant_cpu_to_le16(v);default:return __constant_le16_to_cpu(v);}
        }else{
            switch(path){case 0:return __cpu_to_be16(v);case 1:return __be16_to_cpu(v);case 2:return __constant_cpu_to_be16(v);default:return __constant_be16_to_cpu(v);}
        }
    case 32:
        if(target==0){
            switch(path){case 0:return __cpu_to_le32(v);case 1:return __le32_to_cpu(v);case 2:return __constant_cpu_to_le32(v);default:return __constant_le32_to_cpu(v);}
        }else{
            switch(path){case 0:return __cpu_to_be32(v);case 1:return __be32_to_cpu(v);case 2:return __constant_cpu_to_be32(v);default:return __constant_be32_to_cpu(v);}
        }
    case 64:
        if(target==0){
            switch(path){case 0:return __cpu_to_le64(v);case 1:return __le64_to_cpu(v);case 2:return __constant_cpu_to_le64(v);default:return __constant_le64_to_cpu(v);}
        }else{
            switch(path){case 0:return __cpu_to_be64(v);case 1:return __be64_to_cpu(v);case 2:return __constant_cpu_to_be64(v);default:return __constant_be64_to_cpu(v);}
        }
    default:assert(0);return 0;
    }
}
