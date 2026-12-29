#define CRC64_ECMA182_POLY 0x42F0E1EBA9EA3693ULL
static void generate_crc64_table(uint64_t table[256], uint64_t poly)
{
	uint64_t i, j, c, crc;

	for (i = 0; i < 256; i++) {
		crc = 0;
		c = i << 56;

		for (j = 0; j < 8; j++) {
			if ((crc ^ c) & 0x8000000000000000ULL)
				crc = (crc << 1) ^ poly;
			else
				crc <<= 1;
			c <<= 1;
		}

		table[i] = crc;
	}
}
static inline u64 __maybe_unused
crc64_be_generic(u64 crc, const u8 *p, size_t len)
{
	while (len--)
		crc = (crc << 8) ^ crc64table[(crc >> 56) ^ *p++];
	return crc;
}
