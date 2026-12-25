// SPDX-License-Identifier: GPL-2.0-only
/* Same fixed anonymous local value bounds as the previously tested HIA wrappers. */
#define BAD (UINT64_C(1)<<63)
uint64_t native_linux_crc8_populate_msb_supplied_v1(void*t,uint64_t n,uint64_t poly){if(n!=256||poly>255)return BAD;crc8_populate_msb(t,(u8)poly);return 0;}
uint64_t native_linux_crc8_populate_lsb_supplied_v1(void*t,uint64_t n,uint64_t poly){if(n!=256||poly>255)return BAD;crc8_populate_lsb(t,(u8)poly);return 0;}
uint64_t native_linux_crc8_supplied_values_v1(const void*t,uint64_t tl,const void*data,uint64_t n,uint64_t s){if(tl!=256||n>4096||s>255)return BAD;return crc8(t,data,(size_t)n,(u8)s);}
uint64_t native_linux_crc4_supplied_values_v1(uint64_t s,uint64_t x,uint64_t bits){if(s>15||bits>63)return BAD;return crc4((u8)s,x,(int)bits);}
uint64_t native_linux_crc7_be_supplied_values_v1(const void*d,uint64_t n,uint64_t s){if(n>16384||s>255)return BAD;return crc7_be((u8)s,d,(size_t)n);}
#define WRAP16(name,fn) uint64_t name(const void*d,uint64_t n,uint64_t s){if(n>16384||s>65535)return BAD;return fn((u16)s,d,(size_t)n);}
#define WRAP32(name,fn) uint64_t name(const void*d,uint64_t n,uint64_t s){if(n>16384||s>UINT32_MAX)return BAD;return fn((u32)s,d,(size_t)n);}
WRAP16(native_linux_crc16_supplied_values_v1,crc16)
WRAP16(native_linux_crc_ccitt_supplied_values_v1,crc_ccitt)
WRAP16(native_linux_crc_itu_t_supplied_values_v1,crc_itu_t)
WRAP32(native_linux_crc32_le_supplied_values_v1,crc32_le)
WRAP32(native_linux_crc32_be_supplied_values_v1,crc32_be)
WRAP32(native_linux_crc32c_supplied_values_v1,crc32c)
WRAP16(native_linux_crc_t10dif_supplied_values_v1,crc_t10dif_update)
