/* SPDX-License-Identifier: GPL-2.0-only */
/* Required-read admission precedes unchanged Linux function regions.
 * Actual successful values and source mutations come from the original.
 */
#include <linux/string.h>

#pragma GCC visibility push(hidden)
#include <original_regions/strchr.inc>
#include <original_regions/strnchrnul.inc>
#include <original_regions/strpbrk.inc>
#include <original_regions/strsep.inc>
#pragma GCC visibility pop

#define TOKEN_NULL 18446744073709551615ULL
#define TOKEN_MAX_VIEW 9223372036854775807ULL
#define TOKEN_BAD_SHAPE 18446744073709551360ULL

static volatile u32 original_entries;

static u64 read_cursor8(const volatile u8 *cursor)
{
	u64 value = 0;
	unsigned int index;
	for (index = 0; index < 8; ++index)
		value |= (u64)cursor[index] << (8 * index);
	return value;
}

static void publish_cursor8(volatile u8 *cursor, u64 value)
{
	unsigned int index;
	for (index = 0; index < 8; ++index)
		cursor[index] = (u8)(value >> (8 * index));
}

/* Integer subtraction also covers count=0 with an unused NULL root. */
static u64 relative_address(const void *value, const void *root)
{
	return (u64)(uintptr_t)value - (u64)(uintptr_t)root;
}

static u64 nullable_relative_address(const char *value, const u8 *source)
{
	return value == NULL ? TOKEN_NULL : relative_address(value, source);
}

static int search_reads_resident(const volatile u8 *root, u64 length,
				u8 value, u64 count)
{
	u64 index = 0;
	while (index < count) {
		u8 byte;
		if (index >= length)
			return 0;
		byte = root[index];
		if (byte == 0 || byte == value)
			return 1;
		++index;
	}
	return 1;
}

static int separator_reads_resident(const volatile u8 *source, u64 source_length,
				   const volatile u8 *delimiters, u64 delimiter_length,
				   u64 begin)
{
	u64 index = begin;
	for (;;) {
		u64 delimiter_index = 0;
		u8 byte;
		if (index >= source_length)
			return 0;
		byte = source[index];
		if (byte == 0)
			return 1;
		for (;;) {
			u8 delimiter;
			if (delimiter_index >= delimiter_length)
				return 0;
			delimiter = delimiters[delimiter_index];
			if (delimiter == byte)
				return 1;
			if (delimiter == 0)
				break;
			++delimiter_index;
		}
		++index;
	}
}

TOKEN_PUBLIC u64 reference_linux_strnchrnul_v1(const u8 *root, u64 length,
					     u64 raw_value, u64 raw_count)
{
	char *result;
	original_entries = 0;
	if (length > TOKEN_MAX_VIEW)
		return TOKEN_BAD_SHAPE;
	if (!search_reads_resident(root, length, (u8)raw_value, raw_count))
		return TOKEN_BAD_SHAPE;
	++original_entries;
	result = strnchrnul((const char *)root, (size_t)raw_count, (int)(u8)raw_value);
	return relative_address(result, root);
}

TOKEN_PUBLIC u64 reference_linux_strsep_v1(u8 *source, u64 source_length,
					 const u8 *delimiters, u64 delimiter_length,
					 u8 *cursor, u64 cursor_length)
{
	u64 begin, next;
	char *local_cursor, *result;
	original_entries = 0;
	if (source_length > TOKEN_MAX_VIEW || delimiter_length > TOKEN_MAX_VIEW ||
	    cursor_length != 8)
		return TOKEN_BAD_SHAPE;
	begin = read_cursor8(cursor);
	if (begin != TOKEN_NULL &&
	    !separator_reads_resident(source, source_length, delimiters, delimiter_length, begin))
		return TOKEN_BAD_SHAPE;
	local_cursor = begin == TOKEN_NULL ? NULL : (char *)source + (size_t)begin;
	++original_entries;
	result = strsep(&local_cursor, (const char *)delimiters);
	next = nullable_relative_address(local_cursor, source);
	/* Preserve the original NULL path's zero stores. Still publish an actual
	 * changed local; all admitted non-NULL calls publish all eight bytes.
	 */
	if (!(begin == TOKEN_NULL && local_cursor == NULL))
		publish_cursor8(cursor, next);
	return nullable_relative_address(result, source);
}

TOKEN_PUBLIC u64 reference_linux_string_token_observations_v1(void)
{
	/* No WARN counter exists; the upper word is fixed zero. */
	return (u64)original_entries;
}
