// SPDX-License-Identifier: GPL-2.0-only
typedef unsigned int u32;
u32 native_hia_neutral_i386_value_v1(u32 x){
#if MODE==0
 return x+(u32)IMM;
#else
 return x^(u32)IMM;
#endif
}
