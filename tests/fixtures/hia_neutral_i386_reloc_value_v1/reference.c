// SPDX-License-Identifier: GPL-2.0-only
#include <stdint.h>
uint32_t neutral_reloc(uint32_t kind,uint32_t s,uint32_t a,uint32_t p){
 uint32_t v=s+a;return kind?v-p:v;
}
