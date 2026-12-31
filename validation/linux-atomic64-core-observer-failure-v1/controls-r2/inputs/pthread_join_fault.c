/* SPDX-License-Identifier: GPL-2.0-only
 * Observer fault injection only. No HIA or Linux oracle is called.
 * Both builds include the complete retained transport verbatim.
 */
#define _GNU_SOURCE 1
#include <stdio.h>
#include <stdlib.h>
#include <sched.h>
#include <time.h>
#include <unistd.h>
#ifndef HK_TRANSPORT_SOURCE
#error HK_TRANSPORT_SOURCE must name the exact retained full transport.
#endif
#include HK_TRANSPORT_SOURCE

static atomic_uint stub_entries;
static atomic_uint join_attempts;

static uint64_t never_returning_stub(uint64_t address)
{
    (void)address;
    atomic_fetch_add_explicit(&stub_entries, 1, memory_order_release);
    for (;;) sched_yield();
    __builtin_unreachable();
}

static uint64_t milliseconds(void)
{
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) _Exit(125);
    return (uint64_t)now.tv_sec * UINT64_C(1000) +
           (uint64_t)now.tv_nsec / UINT64_C(1000000);
}

int __wrap_pthread_join(pthread_t thread, void **result)
{
    (void)thread;
    (void)result;
    uint64_t deadline = milliseconds() + UINT64_C(2000);
    while (atomic_load_explicit(&stub_entries, memory_order_acquire) != HK_THREADS) {
        if (milliseconds() >= deadline) {
            dprintf(STDERR_FILENO, "FAULT_SETUP_TIMEOUT\n");
            _Exit(125);
        }
        sched_yield();
    }
    unsigned attempt = atomic_fetch_add_explicit(&join_attempts, 1,
                                                  memory_order_relaxed) + 1;
    dprintf(STDERR_FILENO,
            "FAULT_INJECTED join_attempt=%u alive_stub_threads=%u returned_stub_calls=0 join_errno=%d\n",
            attempt, (unsigned)HK_THREADS, EINVAL);
    return EINVAL;
}

int main(void)
{
    _Alignas(8) uint64_t slot = UINT64_C(0x0123456789abcdef);
    struct hk_request request;
    struct hk_counts rows[HK_THREADS];
    uint64_t returns[HK_THREADS];
    memset(&request, 0, sizeof(request));
    memset(rows, 0, sizeof(rows));
    memset(returns, 0, sizeof(returns));
    atomic_init(&stub_entries, 0);
    atomic_init(&join_attempts, 0);
    request.function = (uint64_t)(uintptr_t)never_returning_stub;
    request.operation = 0;
    request.mode = HK_REGULAR;
    request.slot = (uint64_t)(uintptr_t)&slot;
    request.iterations = 1;
    int code = transport_parallel(&request, returns, HK_THREADS, rows);
    /* The old transport reaches here with eight live blocked stub threads.
     * They never return into transport stack storage. Terminate immediately.
     */
    unsigned alive = atomic_load_explicit(&stub_entries, memory_order_acquire);
    unsigned joins = atomic_load_explicit(&join_attempts, memory_order_relaxed);
    dprintf(STDOUT_FILENO,
            "RETURNED_WITH_LIVE_WORKERS result=%d alive_stub_threads=%u join_attempts=%u returned_stub_calls=0\n",
            code, alive, joins);
    _Exit(code == EINVAL && alive == HK_THREADS && joins == HK_THREADS ? 7 : 124);
}
