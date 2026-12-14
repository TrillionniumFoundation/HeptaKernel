/* SPDX-License-Identifier: GPL-2.0-only
 * Bounded ordinary import observation only. Never a production wait owner.
 */
#include <stdint.h>
#include <stddef.h>

uint64_t wait4_probe_trace[16];
unsigned char wait4_probe_canonical[64];
unsigned char wait4_probe_ledger[128];
unsigned char wait4_probe_plan_before[288];
static uint64_t configured_status;
static uint64_t expected_canonical;
static uint64_t expected_ledger;
static uint64_t expected_plan;

void wait4_probe_configure(uint64_t status, uint64_t canonical,
                          uint64_t ledger, uint64_t plan)
{
    unsigned i;
    configured_status = status;
    expected_canonical = canonical;
    expected_ledger = ledger;
    expected_plan = plan;
    for (i = 0; i < 16; ++i) wait4_probe_trace[i] = 0;
    for (i = 0; i < 64; ++i) wait4_probe_canonical[i] = 0;
    for (i = 0; i < 128; ++i) wait4_probe_ledger[i] = 0;
    for (i = 0; i < 288; ++i) wait4_probe_plan_before[i] = 0;
}

uint64_t native_task_wait_plan(const unsigned char *canonical, uint64_t canonical_bytes,
                              const unsigned char *ledger, uint64_t ledger_bytes,
                              unsigned char *plan, uint64_t plan_bytes)
{
    uint64_t ready = 0;
    unsigned i;
    ++wait4_probe_trace[0];
    wait4_probe_trace[1] = (uint64_t)(uintptr_t)canonical;
    wait4_probe_trace[2] = canonical_bytes;
    wait4_probe_trace[3] = (uint64_t)(uintptr_t)ledger;
    wait4_probe_trace[4] = ledger_bytes;
    wait4_probe_trace[5] = (uint64_t)(uintptr_t)plan;
    wait4_probe_trace[6] = plan_bytes;
    wait4_probe_trace[7] = configured_status;
    wait4_probe_trace[8] = expected_canonical;
    wait4_probe_trace[9] = expected_ledger;
    wait4_probe_trace[10] = expected_plan;
    if (canonical_bytes != 64 || ledger_bytes != 128 || plan_bytes != 288)
        return UINT64_C(0xd000000000000001);
    if ((uint64_t)(uintptr_t)canonical != expected_canonical ||
        (uint64_t)(uintptr_t)ledger != expected_ledger ||
        (uint64_t)(uintptr_t)plan != expected_plan)
        return UINT64_C(0xd000000000000002);
    wait4_probe_trace[11] = 1;
    for (i = 0; i < 64; ++i) wait4_probe_canonical[i] = canonical[i];
    for (i = 0; i < 128; ++i) wait4_probe_ledger[i] = ledger[i];
    for (i = 0; i < 288; ++i) wait4_probe_plan_before[i] = plan[i];
    for (i = 0; i < 8; ++i) ready |= ((uint64_t)plan[i]) << (8 * i);
    wait4_probe_trace[12] = ready;
    for (i = 0; i < 288; ++i)
        plan[i] = (unsigned char)(UINT64_C(0x5a) ^ (uint64_t)(i * 17) ^
                                 ((configured_status >> (8 * (i & 7))) & 255));
    wait4_probe_trace[13] = 288;
    return configured_status;
}
