// SPDX-License-Identifier: GPL-2.0-only
/* Deterministic parser references using complete unchanged Linux sources. */
#include <linux/types.h>
#include <linux/compiler.h>
#if __CHAR_BIT__ != 8 || __SIZEOF_POINTER__ != 8 || __LONG_WIDTH__ != 64
#error "An 8-bit-byte LP64 host is required"
#endif
#if defined(CONFIG_PRINTK)
#error "Logging is outside this isolated parser reference"
#endif
#if defined(_LINUX_UUID_H_) || defined(_LINUX_CTYPE_H) || defined(_LINUX_HEX_H)
#error "Original semantic headers must not be bypassed"
#endif
#if defined(uuid_is_valid) || defined(uuid_parse) || defined(guid_parse) || defined(hex_to_bin) || defined(isxdigit)
#error "Original selected algorithms must not be overridden"
#endif
_Static_assert(sizeof(unsigned int)*__CHAR_BIT__==32,"u32 width");
_Static_assert(sizeof(unsigned long long)*__CHAR_BIT__==64,"u64 width");
_Static_assert(sizeof(long long)*__CHAR_BIT__==64,"s64 width");
_Static_assert(sizeof(size_t)==8,"size_t width");
_Static_assert((char)255>0,"compile with -funsigned-char");
_Static_assert((s64)~0ULL==-1,"two's-complement scalar conversion");

static volatile u32 heptakernel_uuid_guid_original_entries;
#pragma GCC visibility push(hidden)
#include "uuid_guid_v1_locked/lib/ctype.c"
#include "uuid_guid_v1_locked/lib/hexdump.c"
#include "uuid_guid_v1_locked/lib/uuid.c"
#pragma GCC visibility pop

_Static_assert(sizeof(uuid_t)==16 && sizeof(guid_t)==16,"original output structures");
_Static_assert(UUID_STRING_LEN==36 && UUID_SIZE==16,"original format constants");
#define HEPTAKERNEL_EXPORT __attribute__((visibility("default")))
#define HEPTAKERNEL_MAX_LENGTH 0x7fffffffffffffffULL
#define HEPTAKERNEL_BAD_SHAPE ((u64)(s64)-256)

static int heptakernel_uuid_guid_input_admitted(u64 captured_len)
{
    return captured_len>=36 && captured_len<=HEPTAKERNEL_MAX_LENGTH;
}
static int heptakernel_uuid_guid_parser_admitted(u64 captured_len,u64 output_len)
{
    return heptakernel_uuid_guid_input_admitted(captured_len)
        && output_len>=16 && output_len<=HEPTAKERNEL_MAX_LENGTH;
}

HEPTAKERNEL_EXPORT u64
reference_linux_uuid_is_valid_v1(const unsigned char *captured,u64 captured_len)
{
    bool valid;
    heptakernel_uuid_guid_original_entries=0;
    if (!heptakernel_uuid_guid_input_admitted(captured_len))
        return 0;
    ++heptakernel_uuid_guid_original_entries;
    valid=uuid_is_valid((const char *)captured);
    return (u64)valid;
}

HEPTAKERNEL_EXPORT u64
reference_linux_uuid_parse_v1(const unsigned char *captured,u64 captured_len,
                             unsigned char *output,u64 output_len)
{
    uuid_t value;
    unsigned int index;
    int status;
    heptakernel_uuid_guid_original_entries=0;
    if (!heptakernel_uuid_guid_parser_admitted(captured_len,output_len))
        return HEPTAKERNEL_BAD_SHAPE;
    for (index=0;index<16;++index)
        value.b[index]=output[index];
    ++heptakernel_uuid_guid_original_entries;
    status=uuid_parse((const char *)captured,&value);
    /* Expose the original final output on both success and error. */
    for (index=0;index<16;++index)
        output[index]=value.b[index];
    return (u64)(s64)status;
}

HEPTAKERNEL_EXPORT u64
reference_linux_guid_parse_v1(const unsigned char *captured,u64 captured_len,
                             unsigned char *output,u64 output_len)
{
    guid_t value;
    unsigned int index;
    int status;
    heptakernel_uuid_guid_original_entries=0;
    if (!heptakernel_uuid_guid_parser_admitted(captured_len,output_len))
        return HEPTAKERNEL_BAD_SHAPE;
    for (index=0;index<16;++index)
        value.b[index]=output[index];
    ++heptakernel_uuid_guid_original_entries;
    status=guid_parse((const char *)captured,&value);
    /* Expose the original final output on both success and error. */
    for (index=0;index<16;++index)
        output[index]=value.b[index];
    return (u64)(s64)status;
}

HEPTAKERNEL_EXPORT u64 reference_linux_uuid_guid_observations_v1(void)
{
    /* Low32 is selected original entry count; high32 is fixed zero, no WARN counter. */
    return heptakernel_uuid_guid_original_entries;
}
