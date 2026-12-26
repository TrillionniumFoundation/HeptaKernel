/* SPDX-License-Identifier: GPL-2.0-only */
/* CPU handoff races use only the native HIA functions to touch task words. */
#define _GNU_SOURCE
#include <inttypes.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

extern int64_t f0(uintptr_t, uint64_t, uint64_t);
extern int64_t f1(uintptr_t, uint64_t, uint64_t, uint64_t);
extern int64_t f2(uintptr_t, uint64_t, uint64_t, uint64_t);
extern int64_t f3(uintptr_t, uint64_t, uint64_t, uint64_t);
static _Alignas(64) uint64_t slots[64];
static pthread_barrier_t gate;
static unsigned rounds;
static uint64_t wins[2];
#define ARENA ((uintptr_t)slots), sizeof(slots)

static void check(int accepted, const char *why) {
    if (!accepted) {
        fprintf(stderr, "%s\n", why);
        exit(1);
    }
}

static void barrier(void) {
    int r = pthread_barrier_wait(&gate);
    check(r == 0 || r == PTHREAD_BARRIER_SERIAL_THREAD, "barrier");
}

static void *race(void *arg) {
    unsigned who = (uintptr_t)arg;
    int64_t stale = 0;
    uint64_t local = 0;
    for (unsigned i = 0; i < rounds; i++) {
        unsigned mask = 1 + (i & 1);
        int64_t ticket = f2(ARENA, who, 1);
        check(ticket >= 0, "selection");
        if (ticket) {
            local++;
            check(((uint64_t)ticket >> 24) == i + 2, "generation");
            check((ticket & 0xffffff) == (((who+1) << 16) | 256), "cpu or task");
            if (stale)
                check(f3(ARENA, stale, 128) == 0, "stale retire");
            check(f3(ARENA, ticket, mask) == 1, "publish sleep");
            check(f1(ARENA, 1, 3 ^ mask) == 0, "mismatched mask");
        }
        barrier();
        /* Thirds force wake before switch, wake after switch, and free contention. */
        unsigned pattern = i % 3;
        if ((pattern == 0 && ticket) || (pattern == 1 && !ticket)) barrier();
        if (ticket) {
            check(f3(ARENA, ticket, 3) == 1, "commit");
            stale = ticket;
        } else {
            check(f1(ARENA, 1, mask) == 1, "wake lost");
            check(f1(ARENA, 1, 3) == 0, "duplicate wake");
        }
        if ((pattern == 0 && !ticket) || (pattern == 1 && ticket)) barrier();
        barrier();
    }
    wins[who] = local;
    return NULL;
}

int main(int argc, char **argv) {
    pthread_t workers[2];
    check(argc == 2, "rounds");
    rounds = strtoul(argv[1], NULL, 10);
    check(rounds && rounds <= 3000000, "invalid rounds");
    check(f0(ARENA, 1) == 1, "create");
    check(pthread_barrier_init(&gate, NULL, 2) == 0, "init");
    for (uintptr_t i = 0; i < 2; i++)
        check(pthread_create(&workers[i], NULL, race, (void *)i) == 0, "create thread");
    for (unsigned i = 0; i < 2; i++)
        check(pthread_join(workers[i], NULL) == 0, "join");
    check(pthread_barrier_destroy(&gate) == 0, "destroy");
    check(wins[0] + wins[1] == rounds, "exclusive dispatch");
    check(slots[0] == (((uint64_t)rounds + 1) << 24 | 256), "drain");
    for (unsigned i = 1; i < 64; ++i) check(!slots[i], "unrelated state");
    printf("{\"rounds\":%u,\"cpu0\":%" PRIu64 ",\"cpu1\":%" PRIu64 "}\n",
           rounds, wins[0], wins[1]);
    return 0;
}
