// SPDX-License-Identifier: GPL-2.0-only
typedef unsigned int u32;
extern u32 native_hia_neutral_i386_chain_v1(u32);
u32 native_hia_neutral_i386_call_v1(u32 x){return native_hia_neutral_i386_chain_v1(x)^(u32)IMM;}
