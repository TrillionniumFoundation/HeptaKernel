/* SPDX-License-Identifier: GPL-2.0-only */
/* Host-only activation import observer; no descriptor load or task-register load. */
#include <stdint.h>

static const volatile unsigned char *observation_root;
static uint64_t configured_idt_status;
static uint64_t configured_tss_status;
/* Count, overflow flag, then up to eight [kind, scalar, four observation words]. */
static volatile uint64_t observed[50];

static uint64_t read_word(const volatile unsigned char *p)
{
    uint64_t value = 0;
    for (unsigned int i = 0; i != 8; ++i)
        value |= (uint64_t)p[i] << (8 * i);
    return value;
}

void configure(void *observation, uint64_t idt_status, uint64_t tss_status)
{
    observation_root = observation;
    configured_idt_status = idt_status;
    configured_tss_status = tss_status;
    for (unsigned int i = 0; i != 50; ++i)
        observed[i] = 0;
}

const volatile uint64_t *observations(void)
{
    return observed;
}

static void observe(uint64_t kind, uint64_t scalar)
{
    uint64_t index = observed[0]++;
    if (index >= 8) {
        observed[1] = 1;
        return;
    }
    uint64_t at = 2 + 6 * index;
    observed[at] = kind;
    observed[at + 1] = scalar;
    for (unsigned int word = 0; word != 4; ++word)
        observed[at + 2 + word] = read_word(observation_root + 8 * word);
}

uint64_t native_disk_init_idt_activate(uint64_t descriptor)
{
    observe(1, descriptor);
    return configured_idt_status;
}

uint64_t native_disk_init_tss_activate(uint16_t selector)
{
    observe(2, selector);
    return configured_tss_status;
}
