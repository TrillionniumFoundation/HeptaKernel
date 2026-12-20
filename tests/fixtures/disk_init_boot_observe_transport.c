/* SPDX-License-Identifier: GPL-2.0-only
 * Ordinary host providers for copied production transport. No hardware I/O. */
#include <stdint.h>
extern unsigned char loader_alias_retire_state[], timer_start_state[];
uint64_t controlled_status, provider_calls, provider_arguments[3];
uint64_t provider_count_at_entry, provider_status_at_entry;
uint64_t transport_path, captured_entry_rsp;
static uint64_t word(const unsigned char *p) {
    uint64_t result = 0;
    for (unsigned i = 0; i != 8; ++i) result |= (uint64_t)p[i] << (8 * i);
    return result;
}
static uint64_t record(unsigned char *observation, uint64_t first,
                       uint64_t second, uint64_t third) {
    provider_calls += 1;
    provider_arguments[0] = first; provider_arguments[1] = second;
    provider_arguments[2] = third;
    provider_count_at_entry = word(observation);
    provider_status_at_entry = word(observation + 8);
    return controlled_status;
}
uint64_t native_disk_init_loader_alias_retire(uint64_t request, uint64_t tables,
                                            uint64_t receipt) {
    return record(loader_alias_retire_state, request, tables, receipt);
}
uint64_t native_disk_init_timer_start(uint64_t state, uint64_t descriptor,
                                     uint64_t irq_top) {
    return record(timer_start_state, state, descriptor, irq_top);
}
/* Uncalled next-boundary symbols for the shared instruction binder. */
uint64_t native_disk_init_memory_admit(void) { return 0; }
uint64_t native_disk_init_anon_start(void) { return 0; }
uint64_t native_disk_init_boot_progress(void) { return 0; }
