/* SPDX-License-Identifier: GPL-2.0-only */
/* Host-only CR3/PIC import observation; no control-register access or port I/O. */
#include <stdint.h>

static const volatile unsigned char *observation_root;
static uint64_t configured_reload_status;
static uint64_t configured_pic_status;
/* Count, overflow flag, then eight [kind, three scalars, four observation words]. */
static volatile uint64_t observed[66];

static uint64_t read_word(const volatile unsigned char *p)
{
    uint64_t value = 0;
    for (unsigned int i = 0; i != 8; ++i)
        value |= (uint64_t)p[i] << (8 * i);
    return value;
}

void configure(void *observation, uint64_t reload_status, uint64_t pic_status)
{
    observation_root = observation;
    configured_reload_status = reload_status;
    configured_pic_status = pic_status;
    for (unsigned int i = 0; i != 66; ++i)
        observed[i] = 0;
}

const volatile uint64_t *observations(void)
{
    return observed;
}

static void observe(uint64_t kind, uint64_t expected, uint64_t candidate, uint64_t bits)
{
    uint64_t index = observed[0]++;
    if (index >= 8) {
        observed[1] = 1;
        return;
    }
    uint64_t at = 2 + 8 * index;
    observed[at] = kind;
    observed[at + 1] = expected;
    observed[at + 2] = candidate;
    observed[at + 3] = bits;
    for (unsigned int word = 0; word != 4; ++word)
        observed[at + 4 + word] = read_word(observation_root + 8 * word);
}

uint64_t native_disk_init_cr3_reload(uint64_t expected, uint64_t candidate, uint64_t bits)
{
    observe(1, expected, candidate, bits);
    return configured_reload_status;
}

uint64_t native_disk_init_pic_mask_all(void)
{
    observe(2, 0, 0, 0);
    return configured_pic_status;
}
