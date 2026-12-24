// SPDX-License-Identifier: GPL-2.0-only
#include <stdint.h>
typedef uint16_t u16;
typedef uint8_t u8;
#include "ccitt_table.inc"
#include "itu_table.inc"
#include "ccitt_byte.inc"
#include "itu_byte.inc"
uint64_t original_ccitt(uint64_t seed,uint64_t byte){return crc_ccitt_byte((u16)seed,(u8)byte);}
uint64_t original_itu(uint64_t seed,uint64_t byte){return crc_itu_t_byte((u16)seed,(u8)byte);}
