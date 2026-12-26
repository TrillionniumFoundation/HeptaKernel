/* SPDX-License-Identifier: GPL-2.0-only */
/* No C access to shared test words while HIA workers are running. */
#define _GNU_SOURCE
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

extern uint64_t f0(uintptr_t, uintptr_t, uint64_t, uint64_t);
enum { BATCH = 256, THREADS = 4 };
struct pair { _Alignas(64) uint64_t x, y; };
static struct pair locations[BATCH];
static unsigned char observed[THREADS][BATCH];
static pthread_barrier_t gate;
static unsigned batches;
static char *code[THREADS];

static void barrier(void) {
    int r = pthread_barrier_wait(&gate);
    if (r && r != PTHREAD_BARRIER_SERIAL_THREAD) abort();
}

static uintptr_t address(unsigned i, char op) {
    if (op == '-') return 0;
    if (op == 'y' || op == 'Y') return (uintptr_t)&locations[i].y;
    return (uintptr_t)&locations[i].x;
}

static uint64_t value(char op, unsigned lane) {
    if (op == 'T') return lane + 1;
    return op == 'X' || op == 'Y';
}

static void *worker(void *id) {
    unsigned lane = (uintptr_t)id;
    char a = code[lane][0], b = code[lane][1];
    for (unsigned j = 0; j < batches; j++) {
        barrier();
        for (unsigned i = 0; i < BATCH; i++) {
            uint64_t r = a == '-' ? 0 : f0(address(i,a), address(i,b), value(a,lane), value(b,lane));
            if (r > 255) abort();
            observed[lane][i] = r;
        }
        barrier();
    }
    return NULL;
}

int main(int argc, char **argv) {
    pthread_t workers[THREADS];
    if (argc != 6 || pthread_barrier_init(&gate, NULL, THREADS + 1)) return 1;
    batches = strtoul(argv[1], NULL, 10);
    if (!batches || batches > 4096) return 1;
    for (unsigned i = 0; i < THREADS; i++) {
        code[i] = argv[2+i];
        if (strlen(code[i]) != 2 || strspn(code[i], "xXyYT-") != 2) return 1;
        if (pthread_create(&workers[i], NULL, worker, (void *)(uintptr_t)i)) return 1;
    }
    for (unsigned j = 0; j < batches; j++) {
        memset(locations, 0, sizeof locations);
        barrier();
        barrier();
        for (unsigned i = 0; i < BATCH; i++) {
            for (unsigned k = 0; k < THREADS; k++)
                if (putchar(observed[k][i]) == EOF) return 1;
            if (locations[i].x > THREADS || locations[i].y > THREADS) return 1;
            if (putchar(locations[i].x) == EOF || putchar(locations[i].y) == EOF) return 1;
        }
    }
    for (unsigned i = 0; i < THREADS; i++)
        if (pthread_join(workers[i], NULL)) return 1;
    return pthread_barrier_destroy(&gate) || fflush(stdout);
}
