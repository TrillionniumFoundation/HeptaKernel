/* SPDX-License-Identifier: GPL-2.0-only */
/* Record the four external entries for the host-only preparation test. */
#include <stdint.h>
#include <stddef.h>

uint64_t ready_calls;
uint64_t ready_trace[4][7];
uint64_t ready_status[4];

static uint64_t record(uint64_t stage, const void *first, size_t a,
                       const void *second, size_t b, uint64_t third, uint64_t c)
{
    if (ready_calls >= 4) {
        ready_calls++;
        return UINT64_MAX;
    }
    uint64_t *row = ready_trace[ready_calls++];
    row[0] = stage;
    row[1] = (uintptr_t)first;
    row[2] = a;
    row[3] = (uintptr_t)second;
    row[4] = b;
    row[5] = third;
    row[6] = c;
    return ready_status[stage];
}

uint64_t native_disk_init_anon_init(const unsigned char *pool, size_t a,
                                    const unsigned char *claim, size_t b,
                                    unsigned char *context, size_t c)
{
    context[0] ^= 1;
    context[40959] ^= 2;
    return record(0, pool, a, claim, b, (uintptr_t)context, c);
}

uint64_t native_disk_init_stack_start(unsigned char *runtime, size_t a,
                                      unsigned char *startup, size_t b,
                                      unsigned char *page, size_t c)
{
    runtime[511] ^= 4;
    startup[0] ^= 8;
    page[4095] ^= 16;
    return record(1, runtime, a, startup, b, (uintptr_t)page, c);
}

uint64_t native_disk_init_context_start(const unsigned char *request, size_t a,
                                        unsigned char *storage, size_t b)
{
    storage[1279] ^= 32;
    return record(2, request, a, storage, b, 0, 0);
}

uint64_t native_disk_init_timer_handoff(unsigned char *timer, size_t a,
                                        unsigned char *runtime, size_t b,
                                        uint64_t callback, uint64_t capture)
{
    timer[15] ^= 64;
    runtime[0] ^= 128;
    return record(3, timer, a, runtime, b, callback, capture);
}
