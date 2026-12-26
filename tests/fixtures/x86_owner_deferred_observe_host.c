/* SPDX-License-Identifier: GPL-2.0-only */
/* Host-only differential. The two observer bodies and their BSS come from
 * the respective caller sources. Only the branch destinations return here. */
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

extern uint64_t old_observe(uint64_t), new_observe(uint64_t);
extern uint64_t hia_owner_deferred_observe(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
extern unsigned char pml4[66280], task0_stack_top[], task1_stack_top[];
extern uint64_t task0_frame, task1_frame, active_task;
extern uint64_t owner_registration_guard_lo, owner_registration_guard_hi;
extern uint64_t owner_epoch_guard_lo, owner_epoch_guard_hi, owner_epoch;
extern uint64_t owner_lease_held, owner_lease_prior;
extern uint64_t owner_lease_selected_cell, owner_lease_selected_frame;

static unsigned char original[sizeof pml4];
static int checks, accepts, invalid_geometry;

static void compare(uint64_t current, int expected)
{
    memcpy(original, pml4, sizeof original);
    uint64_t reference = old_observe(current);
    if (reference != (uint64_t)expected || memcmp(original, pml4, sizeof original))
        abort();
    uint64_t actual = new_observe(current);
    if (actual != reference || memcmp(original, pml4, sizeof original))
        abort();
    ++checks;
    accepts += expected;
}

static void refuse(uint64_t record, uint64_t cells)
{
    if (hia_owner_deferred_observe(record, cells, 0, 0, 0) != 0)
        abort();
    ++invalid_geometry;
}

int main(void)
{
    uint64_t *fields[] = {
        &owner_lease_held, &owner_epoch, &owner_registration_guard_lo,
        &owner_registration_guard_hi, &owner_epoch_guard_lo, &owner_epoch_guard_hi,
        &owner_lease_prior, &active_task, &owner_lease_selected_frame,
        &owner_lease_selected_cell, &task0_frame, &task1_frame,
    };
    uint64_t f0 = (uintptr_t)task0_stack_top - 160, f1 = (uintptr_t)task1_stack_top - 160;
    for (int dump = 0; dump < 4; ++dump) {
        if (fread(pml4, 1, sizeof pml4, stdin) != sizeof pml4)
            abort();
        uint64_t current = owner_lease_selected_frame;
        compare(current, 1);
        for (unsigned i = 0; i < sizeof fields / sizeof fields[0]; ++i) {
            for (int b = 0; b < 64; ++b) {
                *fields[i] ^= UINT64_C(1) << b;
                compare(current, 0);
                *fields[i] ^= UINT64_C(1) << b;
            }
        }
        for (int b = 0; b < 64; ++b)
            compare(current ^ (UINT64_C(1) << b), 0);
    }
    if (getc(stdin) != EOF)
        abort();
    const uint64_t values[] = {
        0, 1, UINT32_MAX, (uint64_t)UINT32_MAX + 1, INT64_MAX, UINT64_C(1) << 63,
        UINT64_MAX - 3, UINT64_MAX - 2, UINT64_MAX - 1, UINT64_MAX,
    };
    for (unsigned i = 0; i < sizeof values / sizeof values[0]; ++i) {
        uint64_t prior = values[i], odd = prior & 1;
        owner_lease_prior = prior;
        active_task = prior + 1;
        task0_frame = odd ? 0 : f0;
        task1_frame = odd ? f1 : 0;
        owner_lease_selected_cell = (uintptr_t)(odd ? &task0_frame : &task1_frame);
        owner_lease_selected_frame = odd ? f0 : f1;
        compare(owner_lease_selected_frame, prior <= UINT64_MAX - 2);
    }
    /* Both spans must pass geometry before any read. Even the apparently
     * valid companion pointer below is intentionally unmapped. */
    refuse(0, 4096);
    refuse(4096, 0);
    refuse(4097, 8192);
    refuse(8192, 4097);
    refuse(4096, 4096);
    refuse(4096, 4096 + 168);
    refuse(4096 + 16, 4096);
    refuse((1U << 30) - 168, 4096);
    refuse(4096, (1U << 30) - 16);
    refuse(UINT64_MAX - 7, 4096);
    refuse(4096, UINT64_MAX - 7);
    printf("{\"differential\":%d,\"accepted\":%d,\"refused\":%d,\"geometry_refused\":%d}\n",
           checks, accepts, checks - accepts, invalid_geometry);
    return 0;
}
