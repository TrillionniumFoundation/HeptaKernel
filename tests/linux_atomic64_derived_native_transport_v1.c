/* SPDX-License-Identifier: GPL-2.0-only
 * Native transport for six exact original Linux atomic64 derived helpers.
 * Selected Linux function bodies are retained verbatim in the pinned include.
 */
#define _GNU_SOURCE 1
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <limits.h>
#include <pthread.h>
#include <string.h>
#include <errno.h>
#include <stdlib.h>
#if !defined(__x86_64__) || !defined(__GCC_ASM_FLAG_OUTPUTS__)
#error This transport requires x86-64 GCC condition-code outputs.
#endif
#ifdef CONFIG_X86_32
#error A 32-bit Linux configuration is outside this transport.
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
#include <asm/atomic64_64.h>

_Static_assert(CHAR_BIT == 8 && sizeof(long) == 8 && sizeof(void *) == 8,
               "LP64 eight-bit-byte host required");
_Static_assert(sizeof(s64) == 8 && sizeof(u64) == 8 && sizeof(u128) == 16,
               "Linux scalar type widths");
_Static_assert(sizeof(atomic64_t) == 8 && _Alignof(atomic64_t) == 8 &&
               offsetof(atomic64_t, counter) == 0, "Linux atomic64 layout");
_Static_assert(LONG_MIN == (-9223372036854775807L - 1L),
               "Two-complement signed long required");

/* These exact x86 headers select the generic six-helper branches below.
 * Reject accidental selection of another architecture's implementation.
 */
#if defined(arch_atomic64_inc_return) || defined(arch_atomic64_inc_return_relaxed) || \
    defined(arch_atomic64_dec_return) || defined(arch_atomic64_dec_return_relaxed) || \
    defined(arch_atomic64_fetch_inc) || defined(arch_atomic64_fetch_inc_relaxed) || \
    defined(arch_atomic64_fetch_dec) || defined(arch_atomic64_fetch_dec_relaxed) || \
    defined(arch_atomic64_andnot) || defined(arch_atomic64_fetch_andnot) || \
    defined(arch_atomic64_fetch_andnot_relaxed)
#error Unexpected direct derived-helper branch.
#endif
#if !defined(arch_atomic64_add_return) || !defined(arch_atomic64_sub_return) || \
    !defined(arch_atomic64_fetch_add) || !defined(arch_atomic64_fetch_sub) || \
    !defined(arch_atomic64_fetch_and)
#error Required original x86 primitive branch is missing.
#endif
#include "linux_atomic64_derived_v1/original-functions.inc"

static s64 signed_bits(uint64_t value)
{
    s64 result;
    memcpy(&result, &value, sizeof(result));
    return result;
}
#define SLOT(value) ((atomic64_t *)(uintptr_t)(value))
uint64_t oracle_f0(uint64_t slot)
{ return (uint64_t)raw_atomic64_inc_return(SLOT(slot)); }
uint64_t oracle_f1(uint64_t slot)
{ return (uint64_t)raw_atomic64_dec_return(SLOT(slot)); }
uint64_t oracle_f2(uint64_t slot)
{ return (uint64_t)raw_atomic64_fetch_inc(SLOT(slot)); }
uint64_t oracle_f3(uint64_t slot)
{ return (uint64_t)raw_atomic64_fetch_dec(SLOT(slot)); }
uint64_t oracle_f4(uint64_t mask, uint64_t slot)
{ raw_atomic64_andnot(signed_bits(mask), SLOT(slot)); return 0; }
uint64_t oracle_f5(uint64_t mask, uint64_t slot)
{ return (uint64_t)raw_atomic64_fetch_andnot(signed_bits(mask), SLOT(slot)); }

enum { HK_THREADS = 8, HK_UNARY = 0, HK_FIXED_MASK = 1, HK_DISTINCT_BITS = 2 };
struct hk_request {
    uint64_t function, slot, operation, mode, iterations, mask;
};
struct hk_counts { uint64_t returned; };
typedef uint64_t (*hk_fn1)(uint64_t);
typedef uint64_t (*hk_fn2)(uint64_t, uint64_t);
_Static_assert(sizeof(hk_fn1) == sizeof(uintptr_t) &&
               sizeof(hk_fn2) == sizeof(uintptr_t), "Native function pointer ABI");
_Static_assert(sizeof(struct hk_request) == 6 * sizeof(uint64_t), "Request ABI");
_Static_assert(sizeof(struct hk_counts) == sizeof(uint64_t), "Counts ABI");

struct shared {
    pthread_mutex_t gate;
    pthread_cond_t condition;
    unsigned ready;
    int go;
    const struct hk_request *request;
    uint64_t *returns;
    struct hk_counts *counts;
};
struct argument { struct shared *shared; unsigned index; };

static void *worker(void *raw)
{
    struct argument *argument = raw;
    struct shared *shared = argument->shared;
    const struct hk_request *request = shared->request;
    unsigned index = argument->index;
    struct hk_counts *row = &shared->counts[index];
    uint64_t *returns = shared->returns + index * request->iterations;
    pthread_mutex_lock(&shared->gate);
    shared->ready++;
    pthread_cond_broadcast(&shared->condition);
    while (shared->go == 0)
        pthread_cond_wait(&shared->condition, &shared->gate);
    int run = shared->go;
    pthread_mutex_unlock(&shared->gate);
    if (run < 0) return NULL;

    for (uint64_t iteration = 0; iteration < request->iterations; iteration++) {
        uint64_t value;
        if (request->operation < 4) {
            value = ((hk_fn1)(uintptr_t)request->function)(request->slot);
        } else {
            uint64_t mask = request->mode == HK_DISTINCT_BITS
                ? UINT64_C(1) << (index + HK_THREADS * iteration) : request->mask;
            value = ((hk_fn2)(uintptr_t)request->function)(mask, request->slot);
        }
        /* Count only after the selected actual function pointer returned. */
        row->returned++;
        returns[iteration] = value;
    }
    return NULL;
}

int transport_parallel(const struct hk_request *request, uint64_t *returns,
                       uint64_t capacity, struct hk_counts rows[HK_THREADS])
{
    if (!request || !returns || !rows || !request->function || !request->slot ||
        (request->slot & 7) || request->operation >= 6 || request->mode > HK_DISTINCT_BITS ||
        !request->iterations || request->iterations > 512 ||
        capacity != HK_THREADS * request->iterations) return EINVAL;
    if (request->operation < 4 && request->mode != HK_UNARY) return EINVAL;
    if (request->operation >= 4 && request->mode == HK_UNARY) return EINVAL;
    if (request->mode == HK_DISTINCT_BITS && request->iterations != 8) return EINVAL;

    struct shared shared;
    struct argument arguments[HK_THREADS];
    pthread_t threads[HK_THREADS];
    memset(&shared, 0, sizeof(shared));
    memset(rows, 0, sizeof(*rows) * HK_THREADS);
    shared.request = request;
    shared.returns = returns;
    shared.counts = rows;
    unsigned created = 0;
    int code = pthread_mutex_init(&shared.gate, NULL);
    if (code) return code;
    code = pthread_cond_init(&shared.condition, NULL);
    if (code) {
        pthread_mutex_destroy(&shared.gate);
        return code;
    }
    for (; created < HK_THREADS; created++) {
        arguments[created].shared = &shared;
        arguments[created].index = created;
        code = pthread_create(&threads[created], NULL, worker, &arguments[created]);
        if (code) break;
    }
    pthread_mutex_lock(&shared.gate);
    if (created == HK_THREADS) {
        while (shared.ready != HK_THREADS)
            pthread_cond_wait(&shared.condition, &shared.gate);
        shared.go = 1;
    } else {
        /* No selected call is released after partial thread creation. */
        shared.go = -1;
    }
    pthread_cond_broadcast(&shared.condition);
    pthread_mutex_unlock(&shared.gate);
    for (unsigned i = 0; i < created; i++) {
        if (pthread_join(threads[i], NULL)) _Exit(126);
    }
    pthread_cond_destroy(&shared.condition);
    pthread_mutex_destroy(&shared.gate);
    return code;
}
