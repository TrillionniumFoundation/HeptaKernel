/* SPDX-License-Identifier: GPL-2.0-only */
/* Host-only stop-report observation. No port I/O, interrupt change or halt. */
#include <stdint.h>

static const volatile unsigned char *runtime_root;
static const volatile unsigned char *observation_root;
static uint64_t configured_result;
static volatile uint64_t observed[4];
static volatile unsigned char captured_roots[528];

void configure(void *runtime, void *observation, uint64_t result)
{
    runtime_root = runtime;
    observation_root = observation;
    configured_result = result;
    for (unsigned int i = 0; i != 4; ++i)
        observed[i] = 0;
    for (unsigned int i = 0; i != 528; ++i)
        captured_roots[i] = 0;
}

const volatile uint64_t *observations(void)
{
    return observed;
}

const volatile unsigned char *snapshots(void)
{
    return captured_roots;
}

uint64_t native_disk_init_stop_report(uint64_t phase, uint64_t status)
{
    uint64_t previous_calls = observed[0]++;
    if (previous_calls != 0) {
        observed[1] = 1;
        return configured_result;
    }
    observed[2] = phase;
    observed[3] = status;
    for (unsigned int i = 0; i != 512; ++i)
        captured_roots[i] = runtime_root[i];
    for (unsigned int i = 0; i != 16; ++i)
        captured_roots[512 + i] = observation_root[i];
    return configured_result;
}
