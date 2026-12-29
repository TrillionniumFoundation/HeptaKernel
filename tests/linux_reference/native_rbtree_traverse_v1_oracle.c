/* SPDX-License-Identifier: GPL-2.0-only */
/* Ordinary serial host reference. The four locked rbtree files are unchanged. */
#include <linux/rbtree.h>
_Static_assert(sizeof(unsigned long)==8,"This host oracle requires 64-bit unsigned long");
_Static_assert(sizeof(struct rb_node)==24,"Unexpected original rb_node size");
_Static_assert(__builtin_offsetof(struct rb_node,__rb_parent_color)==0,"Parent offset");
_Static_assert(__builtin_offsetof(struct rb_node,rb_right)==8,"Right offset");
_Static_assert(__builtin_offsetof(struct rb_node,rb_left)==16,"Left offset");
#define BAD_REFERENCE ((unsigned long)-512)
static struct rb_node *from_id(void *base,unsigned long count,unsigned long id)
{
    if (!id) return NULL;
    if (id>count) return NULL;
    return (struct rb_node *)base+(id-1);
}
static unsigned long to_id(void *base,unsigned long count,const struct rb_node *node)
{
    unsigned long first=(unsigned long)base,at=(unsigned long)node;
    if (!node) return 0;
    if (at<first || (at-first)%sizeof(struct rb_node) || (at-first)/sizeof(struct rb_node)>=count)
        return BAD_REFERENCE;
    return (at-first)/sizeof(struct rb_node)+1;
}
unsigned long oracle_rb_first_v1(void *base,unsigned long count,unsigned long id)
{
    if (id>count) return BAD_REFERENCE;
    struct rb_root root={from_id(base,count,id)};
    return to_id(base,count,rb_first(&root));
}
unsigned long oracle_rb_last_v1(void *base,unsigned long count,unsigned long id)
{
    if (id>count) return BAD_REFERENCE;
    struct rb_root root={from_id(base,count,id)};
    return to_id(base,count,rb_last(&root));
}
unsigned long oracle_rb_next_v1(void *base,unsigned long count,unsigned long id)
{
    if (!id || id>count) return BAD_REFERENCE;
    return to_id(base,count,rb_next(from_id(base,count,id)));
}
unsigned long oracle_rb_prev_v1(void *base,unsigned long count,unsigned long id)
{
    if (!id || id>count) return BAD_REFERENCE;
    return to_id(base,count,rb_prev(from_id(base,count,id)));
}
unsigned long oracle_rb_first_postorder_v1(void *base,unsigned long count,unsigned long id)
{
    if (id>count) return BAD_REFERENCE;
    struct rb_root root={from_id(base,count,id)};
    return to_id(base,count,rb_first_postorder(&root));
}
unsigned long oracle_rb_next_postorder_v1(void *base,unsigned long count,unsigned long id)
{
    if (id>count) return BAD_REFERENCE;
    return to_id(base,count,rb_next_postorder(from_id(base,count,id)));
}
