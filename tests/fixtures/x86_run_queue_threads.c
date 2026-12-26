/* SPDX-License-Identifier: GPL-2.0-only */
/* Only the linked HIA object accesses slots between barrier and join. */
#define _GNU_SOURCE
#include <inttypes.h>
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

extern uint64_t f0(uintptr_t, uint64_t, uint64_t);
extern uint64_t f1(uintptr_t, uint64_t);

static struct {
    _Alignas(64) uint64_t before[8], q[130], after[8];
} storage;
static _Atomic uint64_t *payload;
static _Atomic unsigned *seen;
static _Atomic uint64_t received, retries;
static pthread_barrier_t barrier;
static unsigned producers, consumers, rounds, total;

static void require(int condition, const char *reason) {
    if (!condition) {
        fprintf(stderr, "%s\n", reason);
        exit(1);
    }
}

static void retry(unsigned *n) {
    if (!(++*n % 128)) sched_yield();
}

static void *worker(void *arg) {
    unsigned who = (uintptr_t)arg;
    unsigned misses = 0;
    uintptr_t base = (uintptr_t)storage.q;
    unsigned last[32] = {0};
    int ret = pthread_barrier_wait(&barrier);
    require(!ret || ret == PTHREAD_BARRIER_SERIAL_THREAD, "barrier");
    if (who < producers) {
        for (unsigned i = 1; i <= rounds; i++) {
            uint64_t task = who * rounds + i;
            atomic_store_explicit(&payload[task], ~task, memory_order_relaxed);
            uint64_t status;
            while (!(status = f0(base, sizeof(storage.q), task))) retry(&misses);
            require(status == 1, "enqueue error");
        }
    } else {
        while (atomic_load_explicit(&received, memory_order_relaxed) < total) {
            uint64_t task = f1(base, sizeof(storage.q));
            if (!task) {
                retry(&misses);
                continue;
            }
            require(task <= total, "out-of-range task");
            require(atomic_load_explicit(&payload[task], memory_order_relaxed) == ~task,
                    "publication order");
            require(atomic_fetch_add_explicit(&seen[task], 1, memory_order_relaxed) == 0,
                    "duplicate task");
            if (consumers == 1) {
                unsigned source = (task - 1) / rounds;
                require(++last[source] == (task - 1) % rounds + 1, "per-producer order");
            }
            atomic_fetch_add_explicit(&received, 1, memory_order_relaxed);
        }
    }
    atomic_fetch_add_explicit(&retries, misses, memory_order_relaxed);
    return NULL;
}

int main(int argc, char **argv) {
    pthread_t threads[64];
    require(argc == 4, "producers consumers tasks");
    producers = strtoul(argv[1], NULL, 10);
    consumers = strtoul(argv[2], NULL, 10);
    rounds = strtoul(argv[3], NULL, 10);
    require(producers && producers <= 32 && consumers && consumers <= 32 &&
            rounds && rounds <= 1000000, "bad shape");
    total = producers * rounds;
    payload = calloc(total + 1, sizeof(*payload));
    seen = calloc(total + 1, sizeof(*seen));
    require(payload && seen, "allocation");
    for (unsigned i = 0; i <= total; i++) {
        atomic_init(&payload[i], 0);
        atomic_init(&seen[i], 0);
    }
    for (unsigned i = 0; i < 8; i++)
        storage.before[i] = storage.after[i] = 0xfeedUL + i;
    require(!pthread_barrier_init(&barrier, NULL, producers + consumers), "init");
    for (unsigned i = 0; i < producers + consumers; i++)
        require(!pthread_create(&threads[i], NULL, worker, (void *)(uintptr_t)i), "create");
    for (unsigned i = 0; i < producers + consumers; i++)
        require(!pthread_join(threads[i], NULL), "join");
    require(received == total && storage.q[0] == total && storage.q[1] == total, "counters");
    for (unsigned i = 1; i <= total; i++) require(seen[i] == 1, "missing task");
    for (unsigned i = 0; i < 64; i++) {
        uint64_t uses = (total + 63 - i) / 64;
        require(storage.q[2+2*i] == uses * 2 && !storage.q[3+2*i], "retirement");
    }
    for (unsigned i = 0; i < 8; i++)
        require(storage.before[i] == 0xfeedUL + i && storage.after[i] == 0xfeedUL + i, "boundary");
    printf("{\"producers\":%u,\"consumers\":%u,\"tasks\":%u,\"retries\":%" PRIu64 "}\n",
           producers, consumers, total, atomic_load(&retries));
    free(seen);
    free(payload);
    return 0;
}
