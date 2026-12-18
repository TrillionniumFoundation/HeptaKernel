/* SPDX-License-Identifier: GPL-2.0-only */
/* Complete Linux generic CRC and table-generator function bodies, fixed at
 * 7595a62d45ee1a2297eafa5f2ef5d0a45142d84d. Full upstream files are retained
 * with this component. CONFIG_CRC32_ARCH is disabled for this reference. */
#ifndef HEPTAKERNEL_LINUX_CRC32_REFERENCE_H
#define HEPTAKERNEL_LINUX_CRC32_REFERENCE_H
#include <stddef.h>
#include <stdint.h>
typedef uint32_t u32;
typedef uint8_t u8;
#define __maybe_unused __attribute__((unused))
#define CRC32_POLY_LE 0xedb88320
#define CRC32_POLY_BE 0x04c11db7
#define CRC32C_POLY_LE 0x82f63b78
static uint32_t crc32table_le[256];
static uint32_t crc32table_be[256];
static uint32_t crc32ctable_le[256];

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

static void crc32cinit_le(void)
{
	crc32init_le_generic(CRC32C_POLY_LE, crc32ctable_le);
}

static void crc32init_be(void)
{
	unsigned i, j;
	uint32_t crc = 0x80000000;

	crc32table_be[0] = 0;

	for (i = 1; i < 256; i <<= 1) {
		crc = (crc << 1) ^ ((crc & 0x80000000) ? CRC32_POLY_BE : 0);
		for (j = 0; j < i; j++)
			crc32table_be[i + j] = crc ^ crc32table_be[j];
	}
}

static inline u32 __maybe_unused
crc32_le_base(u32 crc, const u8 *p, size_t len)
{
	while (len--)
		crc = (crc >> 8) ^ crc32table_le[(crc & 255) ^ *p++];
	return crc;
}

static inline u32 __maybe_unused
crc32_be_base(u32 crc, const u8 *p, size_t len)
{
	while (len--)
		crc = (crc << 8) ^ crc32table_be[(crc >> 24) ^ *p++];
	return crc;
}

static inline u32 __maybe_unused
crc32c_base(u32 crc, const u8 *p, size_t len)
{
	while (len--)
		crc = (crc >> 8) ^ crc32ctable_le[(crc & 255) ^ *p++];
	return crc;
}

#undef __maybe_unused
#endif
