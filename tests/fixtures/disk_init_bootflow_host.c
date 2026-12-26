/* SPDX-License-Identifier: GPL-2.0-only */
/* Host-only probes around the three HIA startup coordinators. */
#include <stddef.h>
#include <stdint.h>

uint64_t startup_calls;
uint64_t startup_trace[6][7];
uint64_t startup_status[6];

static uint64_t record(uint64_t stage, const void *first, size_t a,
                       const void *second, size_t b, void *third, size_t c)
{
    if (startup_calls >= 6) {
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

uint64_t native_disk_init_descriptor_admit(const void *low, size_t a,
                                           const void *high, size_t b, void *state, size_t c)
{
    return record(0, low, a, high, b, state, c);
}

uint64_t native_disk_init_boot_resources(void *state, size_t a,
                                         void *journal, size_t b, void *device, size_t c)
{
    return record(1, state, a, journal, b, device, c);
}

uint64_t native_disk_init_exec_result(const void *disk, size_t a,
                                      void *context, size_t b, void *result, size_t c)
{
    return record(2, disk, a, context, b, result, c);
}

uint64_t native_disk_init_pages_loader(void *state, size_t a,
                                       void *output, size_t b, void *pages, size_t c)
{
    return record(3, state, a, output, b, pages, c);
}

uint64_t native_disk_init_prepare_user(void *state, size_t a,
                                       void *context, size_t b, void *page, size_t c)
{
    return record(4, state, a, context, b, page, c);
}

uint32_t native_enter_user(uint64_t frame)
{
    return (uint32_t)record(5, NULL, frame, NULL, 0, NULL, 0);
}
