/* SPDX-License-Identifier: GPL-2.0-only */
/* Ordinary host reference; never linked into a HeptaKernel target. */
#include <linux/types.h>
#include <linux/sort.h>
static u64 load_word(const void *p)
{
    const unsigned char *v=p;
    u64 out=0;
    for (unsigned int i=0;i<8;i++) out|=(u64)v[i]<<(8*i);
    return out;
}
static int compare_unsigned(const void *a,const void *b)
{
    u64 x=load_word(a),y=load_word(b);
    return (x>y)-(x<y);
}
static int compare_signed(const void *a,const void *b)
{
    u64 x=load_word(a)^((u64)1<<63),y=load_word(b)^((u64)1<<63);
    return (x>y)-(x<y);
}
u64 oracle_sort_u64(void *base,size_t count)
{
    sort(base,count,8,compare_unsigned,NULL);
    return 0;
}
u64 oracle_sort_i64(void *base,size_t count)
{
    sort(base,count,8,compare_signed,NULL);
    return 0;
}
