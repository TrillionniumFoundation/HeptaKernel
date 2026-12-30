/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Bounded admission precedes a real call to the unchanged Linux in4_pton.
 * Admission supplies no returned status, destination bytes or end offset.
 */
#include <linux/inet.h>
#include <linux/hex.h>
#include <linux/string.h>

#pragma GCC visibility push(hidden)
#include <original_regions/in6pton_macros.inc>
#include <original_regions/hex_to_bin.inc>
#include <original_regions/strlen.inc>
#include <original_regions/memcpy.inc>
#include <original_regions/xdigit2bin.inc>
#include <original_regions/in4_pton.inc>
#pragma GCC visibility pop

#define IN4_BAD_SHAPE 18446744073709551360ULL
#define IN4_MAX_VIEW 2147483647ULL
#define IN4_MIN_NEGATIVE_RAW 18446744071562067968ULL
#define IN4_MASK64 18446744073709551615ULL

static volatile u32 original_entries;

static int canonical_int32(u64 raw)
{
	return raw <= IN4_MAX_VIEW || raw >= IN4_MIN_NEGATIVE_RAW;
}

/* Called only after canonical admission. Every intermediate fits signed int. */
static int decode_int32(u64 raw)
{
	if (raw <= IN4_MAX_VIEW)
		return (int)raw;
	return -1 - (int)(IN4_MASK64 - raw);
}

static u64 read_end8(const volatile u8 *bytes)
{
	u64 value = 0;
	unsigned int index;
	for (index = 0; index < 8; ++index)
		value |= (u64)bytes[index] << (8 * index);
	return value;
}

static void publish_end8(volatile u8 *bytes, u64 value)
{
	unsigned int index;
	for (index = 0; index < 8; ++index)
		bytes[index] = (u8)(value >> (8 * index));
}

/* Only decide whether every source read needed by the original is resident.
 * Any complete Linux failure decision is admitted, just like success.
 * Nondecimal/non-dot characters end that decision regardless of whether the
 * original classifies them as an accepted terminator or an invalid byte.
 */
static int required_reads_resident(const volatile u8 *source, u64 source_length,
				  int original_length, int delimiter)
{
	u64 length, position = 0;
	unsigned int groups = 0, value = 0;
	int has_digits = 0;
	if (original_length < 0) {
		length = 0;
		for (;;) {
			if (length >= source_length)
				return 0;
			if (source[length] == 0)
				break;
			++length;
		}
	} else {
		length = (u64)original_length;
	}
	for (;;) {
		u8 byte;
		int signed_byte;
		if (position >= length) {
			byte = 0;
		} else {
			if (position >= source_length)
				return 0;
			byte = source[position];
		}
		signed_byte = byte < 128 ? (int)byte : (int)byte - 256;
		if (byte == 0 || signed_byte == delimiter || byte == ':')
			return 1;
		if (byte == '.') {
			if (!has_digits)
				return 1;
			++groups;
			if (groups >= 4)
				return 1;
			value = 0;
			has_digits = 0;
		} else if (byte >= '0' && byte <= '9') {
			value = value * 10 + (unsigned int)(byte - '0');
			if (value > 255)
				return 1;
			has_digits = 1;
		} else {
			return 1;
		}
		++position;
	}
}

IN4_PUBLIC u64 reference_linux_in4_pton_v1(const u8 *source, u64 source_length,
					 u8 *result, u64 result_length,
					 u64 raw_srclen, u64 raw_delimiter)
{
	int srclen, delimiter, status;
	u64 old_end, encoded_end;
	const char *actual_end;
	original_entries = 0;
	if (source_length > IN4_MAX_VIEW || result_length != 12 ||
	    !canonical_int32(raw_srclen) || !canonical_int32(raw_delimiter))
		return IN4_BAD_SHAPE;
	srclen = decode_int32(raw_srclen);
	delimiter = decode_int32(raw_delimiter);
	if (!required_reads_resident(source, source_length, srclen, delimiter))
		return IN4_BAD_SHAPE;
	/* First result access occurs only after all required reads are admitted.
	 * This is an opaque LP64 pointer representation; it is never dereferenced.
	 * Preserve its initial relative bits if the original leaves *end unchanged.
	 */
	old_end = read_end8(result + 4);
	actual_end = (const char *)(uintptr_t)((u64)(uintptr_t)source + old_end);
	++original_entries;
	status = in4_pton((const char *)source, srclen, result, delimiter, &actual_end);
	encoded_end = (u64)(uintptr_t)actual_end - (u64)(uintptr_t)source;
	publish_end8(result + 4, encoded_end);
	return (u64)(long)status;
}

IN4_PUBLIC u64 reference_linux_in4_pton_observations_v1(void)
{
	/* Upper word is fixed zero; no WARN counter exists. */
	return (u64)original_entries;
}
