/* SPDX-License-Identifier: GPL-2.0-only */
/* Host-only probes around the real HIA admission coordinator. */
#include <stddef.h>
#include <stdint.h>

uint64_t startup_calls;
uint64_t startup_trace[3][7];
uint64_t startup_status[3];

static uint64_t record(uint64_t stage, const void *first, size_t a,
                       const void *second, size_t b, void *third, size_t c)
{
    if (startup_calls >= 3) {
        startup_calls++;
        return UINT64_MAX;
    }
    uint64_t *row = startup_trace[startup_calls++];
    row[0] = stage;
    row[1] = (uintptr_t)first;
    row[2] = a;
    row[3] = (uintptr_t)second;
    row[4] = b;
    row[5] = (uintptr_t)third;
    row[6] = c;
    return startup_status[stage];
}

uint64_t native_disk_init_descriptor_activate(const unsigned char *request, size_t a,
                                              unsigned char *tables, size_t b,
                                              unsigned char *gdt, size_t c)
{
    return record(0, request, a, tables, b, gdt, c);
}

uint64_t native_disk_init_capture_admit(const unsigned char *low, size_t a,
                                       const unsigned char *high, size_t b,
                                       unsigned char *state, size_t c)
{
    return record(1, low, a, high, b, state, c);
}

uint64_t native_disk_init_boot_resources(unsigned char *state, size_t a,
                                          unsigned char *journal, size_t b,
                                          unsigned char *device, size_t c)
{
    return record(2, state, a, journal, b, device, c);
}
