/* SPDX-License-Identifier: GPL-2.0-only */
/* ABI and pthread transport; the selected Linux functions stay unchanged. */
#define _GNU_SOURCE 1
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <limits.h>
#include <pthread.h>
#include <string.h>
#include <stdlib.h>
#include <errno.h>
#if !defined(__x86_64__) || !defined(__GCC_ASM_FLAG_OUTPUTS__)
#error This transport requires x86-64 GCC condition-code outputs.
#endif
#define CONFIG_64BIT 1
#define CONFIG_X86_64 1
#define BITS_PER_LONG 64
#ifdef __CONCAT
#undef __CONCAT
#endif
#include <linux/compiler.h>
#include <linux/types.h>
#include <asm/rmwcc.h>
#include <asm/cmpxchg.h>
#include <asm/cmpxchg_64.h>
#include <asm/atomic.h>
#include "selected-functions.inc"

_Static_assert(CHAR_BIT == 8 && sizeof(void *) == 8 && sizeof(long) == 8,
               "LP64 host required");
_Static_assert(sizeof(int) == 4 && sizeof(atomic_t) == 4 &&
               _Alignof(atomic_t) == 4 && offsetof(atomic_t, counter) == 0,
               "Exact four-byte atomic_t required");
_Static_assert(INT_MIN == (-2147483647 - 1), "Two-complement int required");

static int signed_bits(uint64_t value)
{
    uint32_t low = (uint32_t)value;
    int result;
    memcpy(&result, &low, sizeof(result));
    return result;
}
#define SLOT(p) ((atomic_t *)(uintptr_t)(p))
#if HK_CONDITIONAL
uint64_t oracle_f0(uint64_t p, uint64_t a, uint64_t u)
{ return (uint32_t)raw_atomic_fetch_add_unless(SLOT(p), signed_bits(a), signed_bits(u)); }
uint64_t oracle_f1(uint64_t p, uint64_t a, uint64_t u)
{ return raw_atomic_add_unless(SLOT(p), signed_bits(a), signed_bits(u)); }
uint64_t oracle_f2(uint64_t p) { return raw_atomic_inc_not_zero(SLOT(p)); }
uint64_t oracle_f3(uint64_t p) { return (uint32_t)raw_atomic_dec_if_positive(SLOT(p)); }
uint64_t oracle_f4(uint64_t p) { return raw_atomic_inc_unless_negative(SLOT(p)); }
uint64_t oracle_f5(uint64_t p) { return raw_atomic_dec_unless_positive(SLOT(p)); }
#else
uint64_t oracle_f0(uint64_t p) { return (uint32_t)raw_atomic_inc_return(SLOT(p)); }
uint64_t oracle_f1(uint64_t p) { return (uint32_t)raw_atomic_dec_return(SLOT(p)); }
uint64_t oracle_f2(uint64_t p) { return (uint32_t)raw_atomic_fetch_inc(SLOT(p)); }
uint64_t oracle_f3(uint64_t p) { return (uint32_t)raw_atomic_fetch_dec(SLOT(p)); }
uint64_t oracle_f4(uint64_t a, uint64_t p)
{ raw_atomic_andnot(signed_bits(a), SLOT(p)); return 0; }
uint64_t oracle_f5(uint64_t a, uint64_t p)
{ return (uint32_t)raw_atomic_fetch_andnot(signed_bits(a), SLOT(p)); }
#endif

typedef uint64_t (*fn1)(uint64_t);
typedef uint64_t (*fn2)(uint64_t, uint64_t);
typedef uint64_t (*fn3)(uint64_t, uint64_t, uint64_t);
enum { THREADS = 8 };
struct request {
    uint64_t function, operation, slot, operand, excluded, mode, iterations;
};
struct shared {
    pthread_mutex_t mutex;
    pthread_cond_t condition;
    unsigned ready;
    int go;
    const struct request *request;
    uint64_t *values, *counts;
};
struct argument { struct shared *shared; unsigned index; };

static void check_thread(int code)
{
    /* Unknown pthread ownership must never release live stack/slot owners. */
    if (code) _Exit(126);
}
static void *worker(void *raw)
{
    struct argument *argument = raw;
    struct shared *shared = argument->shared;
    const struct request *r = shared->request;
    unsigned index = argument->index;
    check_thread(pthread_mutex_lock(&shared->mutex));
    shared->ready++;
    check_thread(pthread_cond_broadcast(&shared->condition));
    while (!shared->go)
        check_thread(pthread_cond_wait(&shared->condition, &shared->mutex));
    int go = shared->go;
    check_thread(pthread_mutex_unlock(&shared->mutex));
    if (go < 0) return NULL;
    for (uint64_t i = 0; i < r->iterations; i++) {
        uint64_t value;
#if HK_CONDITIONAL
        if (r->operation < 2)
            value = ((fn3)(uintptr_t)r->function)(r->slot, r->operand, r->excluded);
        else
            value = ((fn1)(uintptr_t)r->function)(r->slot);
#else
        if (r->operation < 4)
            value = ((fn1)(uintptr_t)r->function)(r->slot);
        else {
            uint64_t mask = r->mode == 1
                ? (UINT64_C(0xdeadbeef) << 32) | (UINT64_C(1) << (index * 4 + i))
                : r->operand;
            value = ((fn2)(uintptr_t)r->function)(mask, r->slot);
        }
#endif
        /* A count is added only after the selected function actually returns. */
        shared->values[index * r->iterations + i] = value;
        __atomic_store_n(&shared->counts[index], i + 1, __ATOMIC_RELEASE);
    }
    return NULL;
}

int transport_extensions_parallel(const struct request *r, uint64_t *values,
                                  uint64_t capacity, uint64_t counts[THREADS])
{
    if (!r || !values || !counts || !r->function || !r->slot || (r->slot & 3) ||
        r->operation >= 6 || !r->iterations || r->iterations > 128 ||
        capacity != THREADS * r->iterations || r->mode > 1) return EINVAL;
#if HK_CONDITIONAL
    if (r->mode) return EINVAL;
#else
    if (r->mode && (r->operation < 4 || r->iterations != 4)) return EINVAL;
#endif
    struct shared shared;
    pthread_t threads[THREADS];
    struct argument args[THREADS];
    memset(&shared, 0, sizeof(shared));
    memset(counts, 0, THREADS * sizeof(*counts));
    shared.request = r;
    shared.values = values;
    shared.counts = counts;
    int code = pthread_mutex_init(&shared.mutex, NULL);
    if (code) return code;
    code = pthread_cond_init(&shared.condition, NULL);
    if (code) {
        check_thread(pthread_mutex_destroy(&shared.mutex));
        return code;
    }
    unsigned created = 0;
    for (; created < THREADS; created++) {
        args[created] = (struct argument){ &shared, created };
        code = pthread_create(&threads[created], NULL, worker, &args[created]);
        if (code) break;
    }
    check_thread(pthread_mutex_lock(&shared.mutex));
    if (created == THREADS) {
        while (shared.ready != THREADS)
            check_thread(pthread_cond_wait(&shared.condition, &shared.mutex));
        shared.go = 1;
    } else shared.go = -1;
    check_thread(pthread_cond_broadcast(&shared.condition));
    check_thread(pthread_mutex_unlock(&shared.mutex));
    for (unsigned i = 0; i < created; i++) check_thread(pthread_join(threads[i], NULL));
    check_thread(pthread_cond_destroy(&shared.condition));
    check_thread(pthread_mutex_destroy(&shared.mutex));
    return code;
}
