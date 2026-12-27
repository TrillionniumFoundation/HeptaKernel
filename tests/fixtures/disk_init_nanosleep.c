/* SPDX-License-Identifier: GPL-2.0-only */
#define main poll_trials
#include "disk_init_poll_hpet.c"
#undef main

WORDS(test_flush, 1);
#define TAG (UINT64_C(1)<<63)

static void trial(uint64_t ns, uint64_t address)
{
    initialize(0x12345678, 35);
    packet[9] = address;
    packet[10] = 0x600040;
    packet[14] = 35;
    uint64_t before[20];
    memcpy(before, packet, sizeof packet);
    assert(f31(packet, sizeof packet, 35, TAG|ns) == 0);
    before[14] = 0;
    if (!ns) {
        assert(!memcmp(packet, before, sizeof packet));
        assert(!tasks[107] && !tasks[280] && !test_pdpt[3] && !device[4]);
        return;
    }
    assert(tasks[280] == 1 && packet[0] == 0x102 && !packet[2]);
    assert(tasks[110] == (ns+999999)/1000000 && wait_clock[136] == ns);
    assert(wait_clock[0] == ns && wait_clock[1]-wait_clock[4] == (ns+9)/10);
    assert(!memcmp(tasks+64, before, sizeof before));
    memcpy(interrupt, packet, sizeof interrupt);
    const int damage[] = {0, 1, 4, 5, 6, 136};
    for (size_t i = 0; i < sizeof damage / sizeof damage[0]; ++i) {
        wait_clock[damage[i]] ^= 8;
        refuse(1, 35);
        wait_clock[damage[i]] ^= 8;
    }
    const int stale[] = {67, 73, 110, 286};
    for (size_t i = 0; i < sizeof stale / sizeof stale[0]; ++i) {
        tasks[stale[i]] ^= 0x1000;
        refuse(1, 35);
        tasks[stale[i]] ^= 0x1000;
    }
    set_count(wait_clock[1]-1);
    clock_state[1] = 36;
    assert(f32(interrupt, clock_state, 35) == 0 && !tasks[111]);
    assert(interrupt[0] == 0x102 && tasks[280] == 1);
    set_count(wait_clock[1]);
    clock_state[1] = 37;
    assert(f32(interrupt, clock_state, 36) == 0 && tasks[111] == 37);
    assert(wait_clock[7] == 1 && wait_clock[10] == wait_clock[1]);
    assert(!memcmp(interrupt, before, sizeof before));
}

int main(void)
{
    void *page = (void *)(uintptr_t)0xfed00000;
    void *mapped = mmap(page, 4096, PROT_READ | PROT_WRITE,
                        MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    assert(mapped == page);
    device = mapped;
    assert((uintptr_t)test_flush == 0x4d5000);
    const uint64_t ns[] = {0,1,2,9,10,11,999999,1000000,1000001,9999999,
                            10000000,10000001,59999999,60000000};
    unsigned int checks = 0;
    for (size_t i = 0; i < sizeof ns / sizeof ns[0]; ++i) {
        trial(ns[i], 0x600000);
        trial(ns[i], 0x600003);
        trial(ns[i], 0x600ff0);
        checks += 3;
    }
#ifdef WIDE_TIMESPEC
    const uint64_t last = TAG-4096;
    const uint64_t wide[] = {60000001, 61000000, 61000001, 999999999, 1000000000,
                             1000000001, 4294967297, 86400000000000ULL, last-1, last};
    for (size_t i = 0; i < sizeof wide / sizeof wide[0]; ++i) {
        trial(wide[i], 0x600000);
        trial(wide[i], 0x600003);
        trial(wide[i], 0x600ff0);
        checks += 3;
    }
#endif
    initialize(0,35);
    packet[14] = 35;
    const int errors[] = {-14,-22,-38};
    for (size_t i = 0; i < sizeof errors / sizeof errors[0]; ++i) {
        assert(f31(packet, sizeof packet-1, 35, (uint64_t)errors[i]) == 22 && packet[14] == 35);
        assert(f31(packet, sizeof packet, 35, (uint64_t)errors[i]) == 0);
        assert(packet[14] == (uint64_t)errors[i]);
        packet[14] = 35;
    }
    assert(f31(packet, sizeof packet, 35, TAG) == 22);
    packet[9] = 0x600ff1;
    assert(f31(packet, sizeof packet, 35, TAG|1) == 22);
    packet[9] = 0x600000;
#ifdef WIDE_TIMESPEC
    assert(f31(packet, sizeof packet, 35, TAG|(last+1)) == 22);
    clock_state[1] = UINT64_MAX-100;
    assert(f31(packet, sizeof packet, 35, TAG|1000000000) == 22);
    clock_state[1] = 35;
    packet[14] = 7;
    packet[9] = packet[10] = 0;
    packet[11] = 61;
    assert(f31(packet, sizeof packet, 7, UINT64_C(1)<<32) == 22);
    packet[14] = 35;
    packet[9] = 0x600000;
#else
    assert(f31(packet, sizeof packet, 35, TAG|60000001) == 22);
#endif
    packet[3] = 1;
#ifdef SLEEP_REGISTER
    packet[12] ^= 1;
#endif
    assert(f31(packet, sizeof packet, 35, TAG|1) == 22);
    assert(!tasks[107] && !tasks[280] && !test_pdpt[3] && !device[4]);
    assert(munmap(mapped,4096)==0);
    printf("%u nanosleep calls, %u stale receipts refused\n", checks, refusals);
    return 0;
}
