// SPDX-License-Identifier: GPL-2.0-only
// Record the terminal arguments and return a selected status without timer I/O.
#include <stdint.h>

uint64_t timer_trace[4];
uint64_t timer_result;

uint64_t native_disk_init_timer_start(uint64_t state, uint64_t descriptor, uint64_t irq_top)
{
    timer_trace[0]++;
    timer_trace[1] = state;
    timer_trace[2] = descriptor;
    timer_trace[3] = irq_top;
    return timer_result;
}
