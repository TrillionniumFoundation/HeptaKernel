/* SPDX-License-Identifier: GPL-2.0-only */
/* Host-only wrapper around the complete retained Linux bsearch implementation. */
#include <linux/bsearch.h>
static u64 read_word(const void *p)
{
    const unsigned char *b = p;
    u64 value = 0;
    for (unsigned i = 0; i < 8; ++i) value |= (u64)b[i] << (8*i);
    return value;
}
static int cmp_unsigned(const void *a, const void *b)
{
    u64 x=read_word(a), y=read_word(b);
    return (x>y)-(x<y);
}
static int cmp_signed(const void *a, const void *b)
{
    u64 x=read_word(a)^((u64)1<<63), y=read_word(b)^((u64)1<<63);
    return (x>y)-(x<y);
}
u64 oracle_bsearch_u64(u64 key, const void *base, size_t count)
{
    const unsigned char *found=bsearch(&key,base,count,8,cmp_unsigned);
    return found ? (u64)(found-(const unsigned char *)base)/8 : ~(u64)0;
}
u64 oracle_bsearch_i64(u64 key, const void *base, size_t count)
{
    const unsigned char *found=bsearch(&key,base,count,8,cmp_signed);
    return found ? (u64)(found-(const unsigned char *)base)/8 : ~(u64)0;
}
