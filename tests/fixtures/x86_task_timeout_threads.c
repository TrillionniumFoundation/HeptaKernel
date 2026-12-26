// SPDX-License-Identifier: GPL-2.0-only
/* Race a deadline against a switch and an independent cancellation. */
#define _XOPEN_SOURCE 700
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <inttypes.h>

typedef uint64_t u64;
extern long f0(u64,u64,u64);
extern long f2(u64,u64,u64,u64);
extern long f3(u64,u64,u64,u64);
extern long f5(u64,u64,u64,u64,u64,u64);
extern long f6(u64,u64,u64,u64,u64);
static _Alignas(64) u64 words[192];
static const u64 base = (uintptr_t)words;
static pthread_barrier_t barrier;
static long status[2];
static u64 ticket, tick, rounds;

static void step(void)
{
    int rc = pthread_barrier_wait(&barrier);
    if (rc != 0 && rc != PTHREAD_BARRIER_SERIAL_THREAD)
        abort();
}

static void *finish(void *data)
{
    const unsigned cancel = (uintptr_t)data;
    for (u64 i = 0; i < rounds; ++i) {
        step();
        long rc;
        do {
            rc = f6(base, sizeof(words), ticket, tick, cancel);
        } while (rc == -11);
        status[cancel] = rc;
        step();
    }
    return NULL;
}

int main(int argc, char **argv)
{
    pthread_t ids[2];
    u64 wins[2] = {0};
    if (argc != 2 || !(rounds = strtoull(argv[1], NULL, 10)) || rounds > 10000000)
        return 2;
    if (f0(base,512,1) != 1 || pthread_barrier_init(&barrier, NULL, 3))
        return 3;
    for (uintptr_t i = 0; i < 2; ++i)
        if (pthread_create(&ids[i], NULL, finish, (void *)i))
            return 4;
    for (u64 i = 0; i < rounds; ++i) {
        u64 expected = ((i + 2) << 24) | 256;
        ticket = f2(base,512,i % 64,1);
        tick = 17*i;
        if (ticket != (expected | (((i % 64) + 1) << 16)) ||
            f5(base,sizeof(words),ticket,tick-19,19,1+i%2) != 1)
            return 5;
        if (i%3 == 0 && f3(base,512,ticket,3) != 1)
            return 6;
        step();
        if (i%3 == 1 && f3(base,512,ticket,3) != 1)
            return 7;
        step();
        if (i%3 == 2 && f3(base,512,ticket,3) != 1)
            return 8;
        if (words[0] != expected || words[64] != (ticket | 128) || words[65] != tick)
            return 9;
        if (status[0] == 0 && status[1] == -116)
            ++wins[0];
        else if (status[1] == 0 && status[0] == -116)
            ++wins[1];
        else
            return 10;
    }
    for (unsigned i = 0; i < 2; ++i)
        if (pthread_join(ids[i], NULL))
            return 11;
    pthread_barrier_destroy(&barrier);
    printf("%" PRIu64 " %" PRIu64 "\n", wins[0], wins[1]);
    return 0;
}
