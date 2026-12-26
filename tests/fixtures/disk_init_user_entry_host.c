/* SPDX-License-Identifier: GPL-2.0-only */
/* Host-only replacements. No mode switch or CPU setup executes here. */
#include <stdint.h>
#include <stddef.h>

uint64_t entry_trace[17];
uint64_t entry_results[3];

uint64_t native_disk_init_anon_stack(unsigned char *early, size_t a,
                                     unsigned char *late, size_t b,
                                     unsigned char *page, size_t c)
{
    entry_trace[0]++;
    entry_trace[1] = (uintptr_t)early;
    entry_trace[2] = a;
    entry_trace[3] = (uintptr_t)late;
    entry_trace[4] = b;
    entry_trace[5] = (uintptr_t)page;
    entry_trace[6] = c;
    if (a != 69584 || b != 1680 || c != 4096)
        return (uint64_t)-22;
    return entry_results[0];
}

uint64_t native_disk_init_timer_handoff(unsigned char *timer, size_t a,
                                        unsigned char *runtime, size_t b,
                                        uint64_t callback, uint64_t capture)
{
    entry_trace[7]++;
    entry_trace[8] = (uintptr_t)timer;
    entry_trace[9] = a;
    entry_trace[10] = (uintptr_t)runtime;
    entry_trace[11] = b;
    entry_trace[12] = callback;
    entry_trace[13] = capture;
    return entry_results[1];
}

uint32_t native_enter_user(uint64_t frame)
{
    entry_trace[14]++;
    entry_trace[15] = frame;
    entry_trace[16] = entry_trace[0] + entry_trace[7];
    return (uint32_t)entry_results[2];
}
