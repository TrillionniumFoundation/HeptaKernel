/* SPDX-License-Identifier: GPL-2.0-only */
/* Host-only timer import observer. It performs no privileged operation. */
#include <stdint.h>

static const volatile unsigned char *observation_root;
static uint64_t configured_status;
/* Count, overflow, then eight [state, descriptor, IRQ top, count, old status]. */
static volatile uint64_t observed[42];

static uint64_t read_word(const volatile unsigned char *p)
{
    uint64_t value = 0;
    for (unsigned int i = 0; i != 8; ++i)
        value |= (uint64_t)p[i] << (8 * i);
    return value;
}

void configure(void *observation, uint64_t status)
{
    observation_root = observation;
    configured_status = status;
    for (unsigned int i = 0; i != 42; ++i)
        observed[i] = 0;
}

const volatile uint64_t *observations(void)
{
    return observed;
}

uint64_t native_disk_init_timer_start(uint64_t state, uint64_t descriptor,
                                      uint64_t irq_top)
{
    uint64_t index = observed[0]++;
    if (index >= 8) {
        observed[1] = 1;
        return configured_status;
    }
    uint64_t at = 2 + 5 * index;
    observed[at] = state;
    observed[at + 1] = descriptor;
    observed[at + 2] = irq_top;
    observed[at + 3] = read_word(observation_root);
    observed[at + 4] = read_word(observation_root + 8);
    return configured_status;
}
