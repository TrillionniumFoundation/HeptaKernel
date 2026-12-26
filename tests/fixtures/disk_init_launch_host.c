// SPDX-License-Identifier: GPL-2.0-only
// Host-only stand-ins. No privileged operation runs in this process.
#include <stdint.h>

uint64_t launch_trace[10];
uint64_t launch_result[2];

uint64_t native_disk_init_syscall_start(uint64_t gs, uint64_t callback, uint64_t top,
                                       uint64_t gdt, uint64_t capture)
{
    launch_trace[0]++;
    launch_trace[1] = gs;
    launch_trace[2] = callback;
    launch_trace[3] = top;
    launch_trace[4] = gdt;
    launch_trace[5] = capture;
    return launch_result[0];
}

uint64_t native_disk_init_timer_start(uint64_t irq, uint64_t gs, uint64_t top)
{
    launch_trace[6]++;
    launch_trace[7] = irq;
    launch_trace[8] = gs;
    launch_trace[9] = top;
    if (launch_trace[0] != 1)
        launch_trace[6] = UINT64_MAX;
    return launch_result[1];
}
