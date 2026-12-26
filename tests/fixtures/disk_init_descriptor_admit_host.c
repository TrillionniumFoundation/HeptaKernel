/* SPDX-License-Identifier: GPL-2.0-only */
/* Host-only entry points on each side of the original capture coordinator. */
#include <stdint.h>
#include <stddef.h>

uint64_t early_calls;
uint64_t early_trace[2][7];
uint64_t early_status[2];

static uint64_t record(uint64_t stage, const void *first, size_t a,
                       const void *second, size_t b, void *third, size_t c)
{
    if (early_calls >= 2) {
        early_calls++;
        return UINT64_MAX;
    }
    uint64_t *row = early_trace[early_calls++];
    row[0] = stage;
    row[1] = (uintptr_t)first;
    row[2] = a;
    row[3] = (uintptr_t)second;
    row[4] = b;
    row[5] = (uintptr_t)third;
    row[6] = c;
    return early_status[stage];
}

uint64_t native_disk_init_descriptor_activate(const unsigned char *request, size_t a,
                                              unsigned char *tables, size_t b,
                                              unsigned char *gdt, size_t c)
{
    tables[0] ^= 1;
    tables[4247] ^= 2;
    gdt[0] ^= 4;
    gdt[71] ^= 8;
    return record(0, request, a, tables, b, gdt, c);
}

uint64_t native_disk_init_memory_admit(const unsigned char *low, size_t a,
                                       const unsigned char *high, size_t b,
                                       unsigned char *state, size_t c)
{
    state[0] ^= 16;
    state[184239] ^= 32;
    return record(1, low, a, high, b, state, c);
}
