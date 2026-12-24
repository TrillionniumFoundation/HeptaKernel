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

#define crc32_le_arch crc32_le_base


u32 crc32_le(u32 crc, const void *p, size_t len)
{
	return crc32_le_arch(crc, p, len);
}

static inline u32 crc32(u32 crc, const void *p, size_t len)
{
	return crc32_le(crc, p, len);
}

static inline u32
efi_crc32(const void *buf, unsigned long len)
{
	return (crc32(~0L, buf, len) ^ ~0L);
}
