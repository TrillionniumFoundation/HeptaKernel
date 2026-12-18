/* SPDX-License-Identifier: GPL-2.0-only */
/* Complete selected Linux bodies and macros from
 * 7595a62d45ee1a2297eafa5f2ef5d0a45142d84d.
 * The unsigned constant bit-reversal implementation is valid for every
 * runtime u32 input. It avoids signed promotions in the generic table path. */
#ifndef HEPTAKERNEL_LINUX_ETHER_CRC_REFERENCE_H
#define HEPTAKERNEL_LINUX_ETHER_CRC_REFERENCE_H
#include <stddef.h>
#include <stdint.h>
typedef uint32_t u32;
typedef uint8_t u8;
#define __maybe_unused __attribute__((unused))
#define CRC32_POLY_LE 0xedb88320
static uint32_t crc32table_le[256];

static void crc32init_le_generic(const uint32_t polynomial, uint32_t tab[256])
{
	unsigned i, j;
	uint32_t crc = 1;

	tab[0] = 0;

	for (i = 128; i; i >>= 1) {
		crc = (crc >> 1) ^ ((crc & 1) ? polynomial : 0);
		for (j = 0; j < 256; j += 2 * i)
			tab[i + j] = crc ^ tab[j];
	}
}

static void crc32init_le(void)
{
	crc32init_le_generic(CRC32_POLY_LE, crc32table_le);
}

static inline u32 __maybe_unused
crc32_le_base(u32 crc, const u8 *p, size_t len)
{
	while (len--)
		crc = (crc >> 8) ^ crc32table_le[(crc & 255) ^ *p++];
	return crc;
}

#define __constant_bitrev32(x)	\
({					\
	u32 ___x = x;			\
	___x = (___x >> 16) | (___x << 16);	\
	___x = ((___x & (u32)0xFF00FF00UL) >> 8) | ((___x & (u32)0x00FF00FFUL) << 8);	\
	___x = ((___x & (u32)0xF0F0F0F0UL) >> 4) | ((___x & (u32)0x0F0F0F0FUL) << 4);	\
	___x = ((___x & (u32)0xCCCCCCCCUL) >> 2) | ((___x & (u32)0x33333333UL) << 2);	\
	___x = ((___x & (u32)0xAAAAAAAAUL) >> 1) | ((___x & (u32)0x55555555UL) << 1);	\
	___x;								\
})

#define crc32_le crc32_le_base
#define bitrev32(x) __constant_bitrev32(x)
#define ether_crc(length, data)    bitrev32(crc32_le(~0, data, length))
#define ether_crc_le(length, data) crc32_le(~0, data, length)

#undef __maybe_unused
#endif
