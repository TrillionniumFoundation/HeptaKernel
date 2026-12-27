/* SPDX-License-Identifier: GPL-2.0-only */
#define _XOPEN_SOURCE 700
#include <assert.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>

extern uint64_t f23(uint64_t);
extern uint64_t f24(uint64_t, uint64_t);
extern uint64_t f60(uint64_t);
static volatile uint64_t pending __attribute__((section(".pending"), aligned(8)));
static const uint64_t home[] = {0x5a0000, 0x5b0000};
static pthread_barrier_t barrier;
static uint64_t outcome[2];

enum { trials = 128 };

static void synchronize(void)
{
    int rc = pthread_barrier_wait(&barrier);
    assert(rc == 0 || rc == PTHREAD_BARRIER_SERIAL_THREAD);
}

static void *run(void *data)
{
    int cpu = *(int *)data;
    for (int step = 0; step < trials; ++step) {
        synchronize();
        outcome[cpu] = cpu == 0 && (step & 1) ? f60(home[0]) : f23(home[cpu]);
        synchronize();
    }
    return NULL;
}

int main(void)
{
    assert((uintptr_t)&pending == 0x5a0d70);
    assert(f23(0) == 0 && f60(1) == 0 && pending == 0);
    for (int i = 0; i < 2; ++i) {
        uint64_t a = home[i], b = home[1-i];
        assert(f23(a) == 1 && pending == a);
        assert(f23(a) == 0 && f60(b) == 0 && pending == a);
        assert(f23(b) == 2 && pending == a+1);
        assert(f23(a) == 0 && f23(b) == 0 && pending == a+1);
        assert(f60(a) == 2 && pending == b);
        assert(f60(a) == 0 && f60(b) == 1 && pending == 0);
        assert(f23(a) == 1 && f60(a) == 1);
        /* The consumer released A between B's initial read and join CAS. */
        assert(f24(b, a) == 3 && pending == b);
        assert(f60(b) == 1 && pending == 0);
        assert(f24(b, b) == 0 && f24(b, a+1) == 0 && pending == 0);
    }
    pthread_t senders[2];
    int index[] = {0, 1};
    assert(pthread_barrier_init(&barrier, NULL, 3) == 0);
    for (int i = 0; i < 2; ++i)
        assert(pthread_create(&senders[i], NULL, run, &index[i]) == 0);
    for (int step = 0; step < trials; ++step) {
        if (step & 1)
            assert(f23(home[0]) == 1);
        synchronize();
        synchronize();
        if (!(step & 1)) {
            int first = outcome[0] == 1 ? 0 : 1;
            assert(outcome[first] == 1 && outcome[1-first] == 2);
            assert(f60(home[first]) == 2 && f60(home[1-first]) == 1);
        } else {
            assert((outcome[0] == 2 && outcome[1] == 2) ||
                   (outcome[0] == 1 && (outcome[1] == 1 || outcome[1] == 3)));
            assert(pending == home[1] && f60(home[1]) == 1);
        }
        assert(pending == 0);
    }
    for (int i = 0; i < 2; ++i)
        assert(pthread_join(senders[i], NULL) == 0);
    assert(pthread_barrier_destroy(&barrier) == 0);
    puts("64 simultaneous sends, 64 release races, both publication orders");
}
