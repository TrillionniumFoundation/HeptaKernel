/* SPDX-License-Identifier: GPL-2.0-only */
/* Native transport for the complete retained Linux x86 atomic32 headers.
 * This file adapts types and return ABI; the original Linux bodies are included
 * without editing. Eight pthreads call actual HIA or Linux C function pointers.
 */
#define _GNU_SOURCE 1
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <limits.h>
#include <pthread.h>
#include <stdatomic.h>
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
#include <asm/atomic.h>

_Static_assert(CHAR_BIT == 8 && sizeof(long) == 8 && sizeof(void *) == 8,
               "LP64 eight-bit-byte host required");
_Static_assert(sizeof(s64) == 8 && sizeof(u64) == 8 && sizeof(u128) == 16,
               "Linux scalar type widths");
_Static_assert(sizeof(int) == 4 && sizeof(uint32_t) == 4 &&
               sizeof(atomic_t) == 4 && _Alignof(atomic_t) == 4 &&
               offsetof(atomic_t, counter) == 0, "Linux atomic32 layout");
_Static_assert(INT_MIN == (-2147483647 - 1),
               "Two-complement signed int required");

static int signed_bits(uint64_t value)
{
    uint32_t low = (uint32_t)value;
    int result;
    memcpy(&result, &low, sizeof(result));
    return result;
}
#define SLOT(value) ((atomic_t *)(uintptr_t)(value))
uint64_t oracle_f0(uint64_t slot)
{ return (uint64_t)(uint32_t)arch_atomic_read(SLOT(slot)); }
uint64_t oracle_f1(uint64_t slot, uint64_t value)
{ arch_atomic_set(SLOT(slot), signed_bits(value)); return 0; }
uint64_t oracle_f2(uint64_t value, uint64_t slot)
{ arch_atomic_add(signed_bits(value), SLOT(slot)); return 0; }
uint64_t oracle_f3(uint64_t value, uint64_t slot)
{ arch_atomic_sub(signed_bits(value), SLOT(slot)); return 0; }
uint64_t oracle_f4(uint64_t value, uint64_t slot)
{ return arch_atomic_sub_and_test(signed_bits(value), SLOT(slot)); }
uint64_t oracle_f5(uint64_t slot)
{ arch_atomic_inc(SLOT(slot)); return 0; }
uint64_t oracle_f6(uint64_t slot)
{ arch_atomic_dec(SLOT(slot)); return 0; }
uint64_t oracle_f7(uint64_t slot)
{ return arch_atomic_dec_and_test(SLOT(slot)); }
uint64_t oracle_f8(uint64_t slot)
{ return arch_atomic_inc_and_test(SLOT(slot)); }
uint64_t oracle_f9(uint64_t value, uint64_t slot)
{ return arch_atomic_add_negative(signed_bits(value), SLOT(slot)); }
uint64_t oracle_f10(uint64_t value, uint64_t slot)
{ return (uint64_t)(uint32_t)arch_atomic_add_return(signed_bits(value), SLOT(slot)); }
uint64_t oracle_f11(uint64_t value, uint64_t slot)
{ return (uint64_t)(uint32_t)arch_atomic_sub_return(signed_bits(value), SLOT(slot)); }
uint64_t oracle_f12(uint64_t value, uint64_t slot)
{ return (uint64_t)(uint32_t)arch_atomic_fetch_add(signed_bits(value), SLOT(slot)); }
uint64_t oracle_f13(uint64_t value, uint64_t slot)
{ return (uint64_t)(uint32_t)arch_atomic_fetch_sub(signed_bits(value), SLOT(slot)); }
uint64_t oracle_f14(uint64_t slot, uint64_t expected, uint64_t replacement)
{ return (uint64_t)(uint32_t)arch_atomic_cmpxchg(SLOT(slot), signed_bits(expected), signed_bits(replacement)); }
uint64_t oracle_f15(uint64_t slot, uint64_t expected_slot, uint64_t replacement)
{ return arch_atomic_try_cmpxchg(SLOT(slot), (int *)(uintptr_t)expected_slot, signed_bits(replacement)); }
uint64_t oracle_f16(uint64_t slot, uint64_t replacement)
{ return (uint64_t)(uint32_t)arch_atomic_xchg(SLOT(slot), signed_bits(replacement)); }
uint64_t oracle_f17(uint64_t value, uint64_t slot)
{ arch_atomic_and(signed_bits(value), SLOT(slot)); return 0; }
uint64_t oracle_f18(uint64_t value, uint64_t slot)
{ return (uint64_t)(uint32_t)arch_atomic_fetch_and(signed_bits(value), SLOT(slot)); }
uint64_t oracle_f19(uint64_t value, uint64_t slot)
{ arch_atomic_or(signed_bits(value), SLOT(slot)); return 0; }
uint64_t oracle_f20(uint64_t value, uint64_t slot)
{ return (uint64_t)(uint32_t)arch_atomic_fetch_or(signed_bits(value), SLOT(slot)); }
uint64_t oracle_f21(uint64_t value, uint64_t slot)
{ arch_atomic_xor(signed_bits(value), SLOT(slot)); return 0; }
uint64_t oracle_f22(uint64_t value, uint64_t slot)
{ return (uint64_t)(uint32_t)arch_atomic_fetch_xor(signed_bits(value), SLOT(slot)); }

typedef uint64_t (*hk_fn1)(uint64_t);
typedef uint64_t (*hk_fn2)(uint64_t, uint64_t);
typedef uint64_t (*hk_fn3)(uint64_t, uint64_t, uint64_t);
_Static_assert(sizeof(hk_fn1) == sizeof(uintptr_t) &&
               sizeof(hk_fn2) == sizeof(uintptr_t) &&
               sizeof(hk_fn3) == sizeof(uintptr_t), "Native function pointer ABI");

enum { HK_THREADS = 8, HK_REGULAR = 0, HK_CAS_RETRY = 1 };
struct hk_request {
    uint64_t function, operation, mode, slot, iterations, initial, token_base, attempts_limit;
    uint64_t operand[HK_THREADS], expected_slot[HK_THREADS];
};
struct hk_counts {
    uint64_t returned, zero, one, other, cas_success, cas_failure;
    uint64_t completed, exhausted, expected_errors;
};
_Static_assert(sizeof(struct hk_request) == 24 * sizeof(uint64_t), "Request ABI");
_Static_assert(sizeof(struct hk_counts) == 9 * sizeof(uint64_t), "Counts ABI");

static uint64_t invoke(const struct hk_request *request, unsigned index,
                       uint64_t operand, uint64_t replacement)
{
    uintptr_t function = (uintptr_t)request->function;
    switch (request->operation) {
    case 0: case 5: case 6: case 7: case 8:
        return ((hk_fn1)function)(request->slot);
    case 1:
        return ((hk_fn2)function)(request->slot, operand);
    case 14:
        return ((hk_fn3)function)(request->slot, operand, replacement);
    case 15:
        return ((hk_fn3)function)(request->slot, request->expected_slot[index], replacement);
    case 16:
        return ((hk_fn2)function)(request->slot, replacement);
    default:
        return ((hk_fn2)function)(operand, request->slot);
    }
}
static void returned(struct hk_counts *row, uint64_t value)
{
    /* This routine is reached only after the selected public call returned. */
    row->returned++;
    if (value == 0) row->zero++;
    else if (value == 1) row->one++;
    else row->other++;
}
static uint64_t private_read(uint64_t address)
{
    uint32_t value;
    memcpy(&value, (const void *)(uintptr_t)address, sizeof(value));
    return (uint64_t)value;
}
struct shared {
    pthread_mutex_t gate;
    pthread_cond_t condition;
    unsigned ready, thread_count;
    int go;
    uint64_t mixed_set_function;
    const struct hk_request *request;
    uint64_t *returns;
    struct hk_counts *counts;
    _Atomic uint64_t stop;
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

    if (shared->mixed_set_function) {
        uint64_t value = index == 0
            ? ((hk_fn2)(uintptr_t)request->function)(1, request->slot)
            : ((hk_fn2)(uintptr_t)shared->mixed_set_function)(request->slot, 0);
        returned(row, value);
        returns[0] = value;
        row->completed++;
        return NULL;
    }

    if (request->mode == HK_REGULAR) {
        for (uint64_t i = 0; i < request->iterations; i++) {
            uint64_t replacement = request->token_base + index * request->iterations + i + 1;
            uint64_t value = invoke(request, index, request->operand[index], replacement);
            returned(row, value);
            returns[i] = value;
            row->completed++;
            if (request->operation == 14) {
                if (value == (uint32_t)request->operand[index]) row->cas_success++;
                else row->cas_failure++;
            } else if (request->operation == 15) {
                uint64_t after = private_read(request->expected_slot[index]);
                if (value == 1) {
                    row->cas_success++;
                    if (after != (uint32_t)request->operand[index]) row->expected_errors++;
                } else if (value == 0) {
                    row->cas_failure++;
                    if (after == (uint32_t)request->operand[index]) row->expected_errors++;
                } else row->expected_errors++;
            }
        }
        return NULL;
    }

    uint64_t expected = (uint32_t)request->initial;
    while (row->completed < request->iterations &&
           !atomic_load_explicit(&shared->stop, memory_order_relaxed)) {
        if (row->returned == request->attempts_limit) {
            row->exhausted++;
            atomic_store_explicit(&shared->stop, 1, memory_order_relaxed);
            break;
        }
        if (request->operation == 15)
            expected = private_read(request->expected_slot[index]);
        uint64_t value = invoke(request, index, expected, (uint32_t)(expected + UINT64_C(1)));
        returned(row, value);
        bool success;
        if (request->operation == 14) {
            success = value == expected;
        } else {
            uint64_t after = private_read(request->expected_slot[index]);
            success = value == 1;
            if (value > 1 || (success && after != expected) ||
                (value == 0 && after == expected)) {
                row->expected_errors++;
                atomic_store_explicit(&shared->stop, 1, memory_order_relaxed);
            }
        }
        if (success) {
            row->cas_success++;
            returns[row->completed++] = expected;
            expected = (uint32_t)(expected + UINT64_C(1));
        } else {
            row->cas_failure++;
            /* A failed strong CAS returns the actual observed value. */
            if (request->operation == 14) expected = value;
        }
    }
    return NULL;
}
static int launch(struct shared *shared)
{
    pthread_t threads[HK_THREADS];
    struct argument arguments[HK_THREADS];
    unsigned created = 0;
    int code = pthread_mutex_init(&shared->gate, NULL);
    if (code) return code;
    code = pthread_cond_init(&shared->condition, NULL);
    if (code) {
        pthread_mutex_destroy(&shared->gate);
        return code;
    }
    for (; created < shared->thread_count; created++) {
        arguments[created].shared = shared;
        arguments[created].index = created;
        code = pthread_create(&threads[created], NULL, worker, &arguments[created]);
        if (code) break;
    }
    pthread_mutex_lock(&shared->gate);
    if (created == shared->thread_count) {
        while (shared->ready != shared->thread_count)
            pthread_cond_wait(&shared->condition, &shared->gate);
        shared->go = 1;
    } else {
        /* Partial thread creation releases no subject calls. */
        shared->go = -1;
    }
    pthread_cond_broadcast(&shared->condition);
    pthread_mutex_unlock(&shared->gate);
    for (unsigned i = 0; i < created; i++) {
        int joined = pthread_join(threads[i], NULL);
        /* Do not release stack owners while a join is unknown. */
        if (joined) _Exit(126);
    }
    pthread_cond_destroy(&shared->condition);
    pthread_mutex_destroy(&shared->gate);
    return code;
}
int transport_parallel(const struct hk_request *request, uint64_t *returns,
                       uint64_t capacity, struct hk_counts rows[HK_THREADS])
{
    if (!request || !returns || !rows || !request->function || !request->slot ||
        (request->slot & 3) || request->operation >= 23 || request->mode > HK_CAS_RETRY ||
        !request->iterations || request->iterations > 4096 ||
        capacity != HK_THREADS * request->iterations) return EINVAL;
    if (request->mode == HK_CAS_RETRY &&
        ((request->operation != 14 && request->operation != 15) ||
         !request->attempts_limit || request->attempts_limit > 1000000)) return EINVAL;
    if (request->operation == 15) {
        for (unsigned i = 0; i < HK_THREADS; i++) {
            if (!request->expected_slot[i] || (request->expected_slot[i] & 3) ||
                request->expected_slot[i] == request->slot) return EINVAL;
            for (unsigned j = 0; j < i; j++)
                if (request->expected_slot[i] == request->expected_slot[j]) return EINVAL;
        }
        if (request->mode == HK_REGULAR && request->iterations != 1) return EINVAL;
    }
    struct shared shared;
    memset(&shared, 0, sizeof(shared));
    memset(rows, 0, sizeof(*rows) * HK_THREADS);
    shared.thread_count = HK_THREADS;
    shared.request = request;
    shared.returns = returns;
    shared.counts = rows;
    atomic_init(&shared.stop, 0);
    return launch(&shared);
}

int transport_set_rmw(uint64_t fetch_add, uint64_t set, uint64_t slot,
                      uint64_t returns[HK_THREADS], struct hk_counts rows[HK_THREADS])
{
    if (!fetch_add || !set || !slot || (slot & 3) || !returns || !rows) return EINVAL;
    struct hk_request request;
    struct shared shared;
    memset(&request, 0, sizeof(request));
    memset(&shared, 0, sizeof(shared));
    memset(rows, 0, sizeof(*rows) * HK_THREADS);
    request.function = fetch_add;
    request.operation = 12;
    request.slot = slot;
    request.iterations = 1;
    shared.thread_count = 2;
    shared.mixed_set_function = set;
    shared.request = &request;
    shared.returns = returns;
    shared.counts = rows;
    atomic_init(&shared.stop, 0);
    return launch(&shared);
}
