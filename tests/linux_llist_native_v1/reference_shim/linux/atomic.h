/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef HEPTA_LLIST_REF_ATOMIC_H
#define HEPTA_LLIST_REF_ATOMIC_H
#include <stdbool.h>
#define READ_ONCE(value) __atomic_load_n(&(value), __ATOMIC_RELAXED)
#define WRITE_ONCE(slot, value) __atomic_store_n(&(slot), (value), __ATOMIC_RELAXED)
#define smp_load_acquire(address) __atomic_load_n((address), __ATOMIC_ACQUIRE)
#define try_cmpxchg(address, expected, desired) \
    __atomic_compare_exchange_n((address), (expected), (desired), false, \
                                __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST)
#define xchg(address, desired) __atomic_exchange_n((address), (desired), __ATOMIC_SEQ_CST)
#endif
