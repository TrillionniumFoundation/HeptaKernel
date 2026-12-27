/* SPDX-License-Identifier: GPL-2.0-only */
#define main poll_trials
#include "disk_init_poll_hpet.c"
#undef main

WORDS(test_flush, 1);
#define TAG (UINT64_C(1)<<63)

static void check_clock(uint64_t id, uint64_t ns)
{
    initialize(0x600003, 35);
    packet[14] = 230;
    packet[9] = id;
    packet[5] = 0x600040;
    uint64_t old[20];
    memcpy(old, packet, sizeof old);
    assert(f31(packet, sizeof packet, 35, TAG|ns) == 22);
    assert(!memcmp(old, packet, sizeof old));
    assert(f31(packet, sizeof packet, 230, TAG|ns) == 0);
    old[14] = 0;
    assert(!memcmp(tasks+64, old, sizeof old));
    assert(wait_clock[136] == ns && wait_clock[137] == 230);
    assert(wait_clock[138] == id && wait_clock[139] == 0x600003);
    memcpy(interrupt, packet, sizeof interrupt);
    const int fields[] = {136, 137, 138, 139};
    for (size_t k=0; k<sizeof fields / sizeof fields[0]; ++k) {
        wait_clock[fields[k]] ^= 1;
        refuse(1, 35);
        wait_clock[fields[k]] ^= 1;
    }
    for (size_t k=73; k<=75; ++k) {
        tasks[k] ^= 1;
        refuse(1, 35);
        tasks[k] ^= 1;
    }
    set_count(wait_clock[1]-1);
    clock_state[1] = 36;
    assert(f32(interrupt, clock_state, 35) == 0 && tasks[280] == 1);
    set_count(wait_clock[1]);
    clock_state[1] = 37;
    assert(f32(interrupt, clock_state, 36) == 0 && tasks[111] == 37);
    assert(!memcmp(interrupt, old, sizeof old));
}

int main(void)
{
    void *page = (void *)(uintptr_t)0xfed00000;
    void *mapped = mmap(page, 4096, PROT_READ | PROT_WRITE,
                        MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    assert(mapped == page);
    device = mapped;
    assert((uintptr_t)test_flush == 0x4d5000);
    const unsigned ids[] = {0,1,7,11};
    const unsigned durations[] = {1,9,10,11,999999,1000001,10000001,60000000};
    for (size_t i=0; i<sizeof ids / sizeof ids[0]; ++i)
        for (size_t j=0; j<sizeof durations / sizeof durations[0]; ++j)
            check_clock(ids[i], durations[j]);
    initialize(0x600000,35);
    packet[14] = 230;
    packet[9] = 3;
    assert(f31(packet, sizeof packet, 230, TAG|1) == 22);
    packet[9] = 1;
    packet[10] = 1;
    assert(f31(packet, sizeof packet, 230, TAG|1) == 22);
    packet[10] = 0;
    packet[11] = 0x600ff1;
    assert(f31(packet, sizeof packet, 230, TAG|1) == 22);
    assert(!tasks[107] && !tasks[280] && !test_pdpt[3] && !device[4]);
    assert(munmap(mapped,4096)==0);
    printf("32 clock sleeps, %u stale receipts refused\n", refusals);
    return 0;
}
