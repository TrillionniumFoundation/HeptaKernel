// SPDX-License-Identifier: GPL-2.0-only
// Only the privileged IDT and TSS operations use recording substitutes.
#include <stdint.h>

uint64_t descriptor_trace[5];
uint64_t descriptor_status[2];

uint64_t native_disk_init_idt_activate(uint64_t idtr)
{
    descriptor_trace[0]++;
    descriptor_trace[1] = idtr;
    descriptor_trace[4] = descriptor_trace[4] * 10 + 1;
    return descriptor_status[0];
}

uint64_t native_disk_init_tss_activate(uint16_t selector)
{
    descriptor_trace[2]++;
    descriptor_trace[3] = selector;
    descriptor_trace[4] = descriptor_trace[4] * 10 + 2;
    return descriptor_status[1];
}
