/* SPDX-License-Identifier: GPL-2.0-only */
/* ABI adapters only. The locked original llist.h and lib/llist.c are unchanged. */
#include <stddef.h>
#include <stdint.h>
#include <linux/llist.h>
_Static_assert(sizeof(void *) == 8 && sizeof(uintptr_t) == 8, "LP64 pointer ABI");
_Static_assert(sizeof(struct llist_head) == 8 && sizeof(struct llist_node) == 8,
               "one-word head and node");
_Static_assert(offsetof(struct llist_head, first) == 0 &&
               offsetof(struct llist_node, next) == 0, "first-word layout");
#define NODE(value) ((struct llist_node *)(uintptr_t)(value))
#define HEAD(value) ((struct llist_head *)(uintptr_t)(value))
uint64_t ref_f0(uint64_t first, uint64_t last, uint64_t head)
{ return (uint64_t)llist_add_batch(NODE(first), NODE(last), HEAD(head)); }
uint64_t ref_f1(uint64_t node, uint64_t head)
{ return (uint64_t)llist_add(NODE(node), HEAD(head)); }
uint64_t ref_f2(uint64_t head)
{ return (uint64_t)(uintptr_t)llist_del_all(HEAD(head)); }
uint64_t ref_f3(uint64_t head)
{ return (uint64_t)(uintptr_t)llist_del_first(HEAD(head)); }
uint64_t ref_f4(uint64_t head, uint64_t node)
{ return (uint64_t)llist_del_first_this(HEAD(head), NODE(node)); }
uint64_t ref_f5(uint64_t first)
{ return (uint64_t)(uintptr_t)llist_reverse_order(NODE(first)); }
uint64_t ref_f6(uint64_t node)
{ init_llist_node(NODE(node)); return 0; }
uint64_t ref_f7(uint64_t head)
{ return (uint64_t)(uintptr_t)llist_del_first_init(HEAD(head)); }
