// SPDX-License-Identifier: GPL-2.0-only
/* Unprivileged substitutes for capture and stop, linked only by the host test. */
#include <stdint.h>
#include <string.h>

uint8_t *runtime_bytes;
uint64_t calls, trace[2][3], diagnostic, response;

uint64_t native_disk_init_fault_capture(uint64_t frame, uint64_t low, uint64_t high)
{
    const uint64_t captured_phase = 15;
    if (calls < 2) {
        trace[calls][0] = frame;
        trace[calls][1] = low;
        trace[calls][2] = high;
    }
    ++calls;
    memcpy(runtime_bytes + 16, &captured_phase, 8);
    return diagnostic;
}

uint64_t native_disk_init_stop_report(uint64_t phase, uint64_t status)
{
    if (calls < 2) {
        trace[calls][0] = phase;
        trace[calls][1] = status;
        memcpy(&trace[calls][2], runtime_bytes + 120, 8);
    }
    ++calls;
    return response;
}
