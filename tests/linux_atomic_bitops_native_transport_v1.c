/* SPDX-License-Identifier: GPL-2.0-only */
/* Host transport for exact retained Linux bitops and bounded native pthreads.
 * The original bitops/rmwcc/asm/args headers are included without editing.
 * Linux environment shims are separately retained by the Python driver.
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
#if !defined(__x86_64__) || !defined(__GCC_ASM_FLAG_OUTPUTS__)
#error This transport requires x86-64 GCC condition-code outputs.
#endif
_Static_assert(CHAR_BIT == 8 && sizeof(long) == 8 && sizeof(void *) == 8,
               "LP64 eight-bit-byte host required");
_Static_assert(LONG_MIN == (-9223372036854775807L - 1L),
               "Two-complement signed long required");
#define BITS_PER_LONG 64
#define U64_C(x) x##ULL
#define _LINUX_BITOPS_H 1
#ifdef __CONCAT
#undef __CONCAT
#endif
#include <linux/compiler.h>
#include <asm/asm.h>
#include <asm/bitops.h>

typedef uint64_t (*hk_fn)(uint64_t, uint64_t);
_Static_assert(sizeof(hk_fn) == sizeof(uintptr_t), "Native function pointer ABI");

static long signed_nr(uint64_t nr)
{
    long result;
    memcpy(&result, &nr, sizeof(result));
    return result;
}
#define TARGET(base) ((volatile unsigned long *)(uintptr_t)(base))
uint64_t oracle_f0(uint64_t nr, uint64_t base)
{ return arch_test_and_set_bit(signed_nr(nr), TARGET(base)); }
uint64_t oracle_f1(uint64_t nr, uint64_t base)
{ return arch_test_and_clear_bit(signed_nr(nr), TARGET(base)); }
uint64_t oracle_f2(uint64_t nr, uint64_t base)
{ return arch_test_and_change_bit(signed_nr(nr), TARGET(base)); }
uint64_t oracle_f3(uint64_t nr, uint64_t base)
{ arch_set_bit(signed_nr(nr), TARGET(base)); return 0; }
uint64_t oracle_f4(uint64_t nr, uint64_t base)
{ arch_clear_bit(signed_nr(nr), TARGET(base)); return 0; }
uint64_t oracle_f5(uint64_t nr, uint64_t base)
{ arch_change_bit(signed_nr(nr), TARGET(base)); return 0; }
uint64_t oracle_f6(uint64_t nr, uint64_t base)
{ return arch_test_and_set_bit_lock(signed_nr(nr), TARGET(base)); }
uint64_t oracle_f7(uint64_t nr, uint64_t base)
{ arch_clear_bit_unlock(signed_nr(nr), TARGET(base)); return 0; }

enum { HK_THREADS = 8 };
struct hk_counts {
    uint64_t returned, zero, one, other;
    uint64_t lock_attempts, critical_entries, unlock_returns, exhausted;
};
struct hk_lock_observation {
    uint64_t counter, overlaps, active_at_end, stopped;
};
_Static_assert(sizeof(struct hk_counts) == 8 * sizeof(uint64_t), "Counts ABI");
_Static_assert(sizeof(struct hk_lock_observation) == 4 * sizeof(uint64_t),
               "Lock observation ABI");

struct shared {
    pthread_mutex_t gate;
    pthread_cond_t condition;
    unsigned ready;
    int go, mode;
    hk_fn operation, unlock;
    uint64_t base, nr[HK_THREADS], iterations[HK_THREADS], attempts_limit;
    struct hk_counts *counts;
    _Atomic uint64_t stop, active, overlaps, counter;
};
struct argument { struct shared *shared; unsigned index; };

static void returned(struct hk_counts *row, uint64_t value)
{
    /* This function is reached only after the function pointer has returned. */
    row->returned++;
    if (value == 0) row->zero++;
    else if (value == 1) row->one++;
    else row->other++;
}
static void *worker(void *raw)
{
    struct argument *argument = raw;
    struct shared *shared = argument->shared;
    unsigned index = argument->index;
    struct hk_counts *row = &shared->counts[index];
    pthread_mutex_lock(&shared->gate);
    shared->ready++;
    pthread_cond_broadcast(&shared->condition);
    while (shared->go == 0)
        pthread_cond_wait(&shared->condition, &shared->gate);
    int run = shared->go;
    pthread_mutex_unlock(&shared->gate);
    if (run < 0) return NULL;

    if (shared->mode == 0) {
        for (uint64_t i = 0; i < shared->iterations[index]; i++) {
            uint64_t value = shared->operation(shared->nr[index], shared->base);
            returned(row, value);
        }
        return NULL;
    }
    for (uint64_t i = 0; i < shared->iterations[index]; i++) {
        bool acquired = false;
        while (!atomic_load_explicit(&shared->stop, memory_order_relaxed)) {
            if (row->lock_attempts == shared->attempts_limit) {
                row->exhausted++;
                atomic_store_explicit(&shared->stop, 1, memory_order_relaxed);
                break;
            }
            uint64_t value = shared->operation(shared->nr[index], shared->base);
            returned(row, value);
            row->lock_attempts++;
            if (value > 1) {
                atomic_store_explicit(&shared->stop, 1, memory_order_relaxed);
                break;
            }
            if (value == 0) { acquired = true; break; }
        }
        if (!acquired) break;

        row->critical_entries++;
        if (atomic_fetch_add_explicit(&shared->active, 1, memory_order_relaxed))
            atomic_fetch_add_explicit(&shared->overlaps, 1, memory_order_relaxed);
        /* Separate atomic observers do not grant the lock. Atomic load/store,
         * instead of a non-atomic counter, avoid C undefined behavior when
         * a deliberately wrong implementation permits overlapping entrants.
         */
        uint64_t value = atomic_load_explicit(&shared->counter, memory_order_relaxed);
        for (volatile unsigned delay = 0; delay < 32; delay++)
            atomic_signal_fence(memory_order_seq_cst);
        atomic_store_explicit(&shared->counter, value + 1, memory_order_relaxed);
        atomic_fetch_sub_explicit(&shared->active, 1, memory_order_relaxed);

        uint64_t release = shared->unlock(shared->nr[index], shared->base);
        returned(row, release);
        row->unlock_returns++;
        if (release != 0)
            atomic_store_explicit(&shared->stop, 1, memory_order_relaxed);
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
    for (; created < HK_THREADS; created++) {
        arguments[created].shared = shared;
        arguments[created].index = created;
        code = pthread_create(&threads[created], NULL, worker, &arguments[created]);
        if (code) break;
    }
    pthread_mutex_lock(&shared->gate);
    if (created == HK_THREADS) {
        while (shared->ready != HK_THREADS)
            pthread_cond_wait(&shared->condition, &shared->gate);
        shared->go = 1;
    } else {
        /* A partial creation never releases any subject call. */
        shared->go = -1;
    }
    pthread_cond_broadcast(&shared->condition);
    pthread_mutex_unlock(&shared->gate);
    for (unsigned i = 0; i < created; i++) {
        int joined = pthread_join(threads[i], NULL);
        if (!code && joined) code = joined;
    }
    pthread_cond_destroy(&shared->condition);
    pthread_mutex_destroy(&shared->gate);
    return code;
}
int transport_parallel(uint64_t function, uint64_t base,
                       const uint64_t nr[HK_THREADS],
                       const uint64_t iterations[HK_THREADS],
                       struct hk_counts rows[HK_THREADS])
{
    if (!function || !base || !nr || !iterations || !rows) return EINVAL;
    struct shared shared;
    memset(&shared, 0, sizeof(shared));
    memset(rows, 0, sizeof(*rows) * HK_THREADS);
    shared.operation = (hk_fn)(uintptr_t)function;
    shared.base = base;
    shared.counts = rows;
    atomic_init(&shared.stop, 0);
    atomic_init(&shared.active, 0);
    atomic_init(&shared.overlaps, 0);
    atomic_init(&shared.counter, 0);
    for (unsigned i = 0; i < HK_THREADS; i++) {
        if (!iterations[i] || iterations[i] > 1000000) return EINVAL;
        shared.nr[i] = nr[i];
        shared.iterations[i] = iterations[i];
    }
    return launch(&shared);
}
int transport_lock_pair(uint64_t lock, uint64_t unlock, uint64_t base,
                        uint64_t nr, uint64_t critical_sections,
                        uint64_t attempts_limit, struct hk_counts rows[HK_THREADS],
                        struct hk_lock_observation *observation)
{
    if (!lock || !unlock || !base || !rows || !observation ||
        !critical_sections || critical_sections > 4096 ||
        !attempts_limit || attempts_limit > 10000000) return EINVAL;
    struct shared shared;
    memset(&shared, 0, sizeof(shared));
    memset(rows, 0, sizeof(*rows) * HK_THREADS);
    memset(observation, 0, sizeof(*observation));
    shared.mode = 1;
    shared.operation = (hk_fn)(uintptr_t)lock;
    shared.unlock = (hk_fn)(uintptr_t)unlock;
    shared.base = base;
    shared.attempts_limit = attempts_limit;
    shared.counts = rows;
    atomic_init(&shared.stop, 0);
    atomic_init(&shared.active, 0);
    atomic_init(&shared.overlaps, 0);
    atomic_init(&shared.counter, 0);
    for (unsigned i = 0; i < HK_THREADS; i++) {
        shared.nr[i] = nr;
        shared.iterations[i] = critical_sections;
    }
    int code = launch(&shared);
    observation->counter = atomic_load_explicit(&shared.counter, memory_order_relaxed);
    observation->overlaps = atomic_load_explicit(&shared.overlaps, memory_order_relaxed);
    observation->active_at_end = atomic_load_explicit(&shared.active, memory_order_relaxed);
    observation->stopped = atomic_load_explicit(&shared.stop, memory_order_relaxed);
    return code;
}
