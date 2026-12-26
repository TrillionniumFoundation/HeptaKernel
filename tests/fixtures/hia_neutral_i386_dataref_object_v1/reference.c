// SPDX-License-Identifier: GPL-2.0-only
typedef unsigned int u32;
extern const unsigned char __ordinary_rodata[256];
u32 native_hia_neutral_i386_dataref_v1(u32 i){return i<256?__ordinary_rodata[i]:256;}
