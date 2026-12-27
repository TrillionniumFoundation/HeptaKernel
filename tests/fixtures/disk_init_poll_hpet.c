/* SPDX-License-Identifier: GPL-2.0-only */
/* Exercise the HIA scheduler against a private RAM page modeling the HPET.
 * No physical device, kernel mapping or privileged instruction is required. */
#define _GNU_SOURCE
#include <sys/mman.h>
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define WORDS(name, n) \
    static uint64_t name[n] __attribute__((section("." #name), aligned(8)))
WORDS(packet, 20);
WORDS(interrupt, 20);
WORDS(clock_state, 32);
WORDS(tasks, 288);
WORDS(wait_clock, 512);
WORDS(test_pdpt, 512);
WORDS(test_pd, 512);
WORDS(test_pt, 512);

static volatile uint32_t *device;
static unsigned int refusals, accepted, deliveries;

static void set_count(uint64_t count)
{
    device[0xf0/4] = (uint32_t)count;
    device[0xf4/4] = (uint32_t)(count >> 32);
}

extern uint64_t f31(uint64_t *, uint64_t, uint64_t, uint64_t);
extern uint64_t f32(uint64_t *, uint64_t *, uint64_t);

static uint64_t request(void)
{
    return f31(packet, sizeof packet, 7, UINT64_C(1) << 32);
}

static void initialize(uint64_t ms, uint64_t start)
{
    memset(tasks, 0, sizeof tasks);
    memset(test_pdpt, 0, sizeof test_pdpt);
    memset(test_pd, 0, sizeof test_pd);
    memset(test_pt, 0, sizeof test_pt);
    memset(wait_clock, 0, sizeof wait_clock);
    device[0] = 8192;
    device[1] = 10000000;
    device[4] = 0;
    set_count(UINT64_C(0xffffffff)-50000);
    memset(interrupt, 0, sizeof interrupt);
    memset(packet, 0, sizeof packet);
    clock_state[1] = start;
    packet[0] = 0x101;
    packet[2] = 1;
    packet[11] = ms;
    packet[14] = 7;
    packet[15] = 0x400001e7;
#ifdef SLEEP_SITES
    packet[12] = packet[15];
#endif
    packet[16] = 0x43;
    packet[17] = 0x246;
#ifdef SLEEP_STACK
    packet[4] = packet[17];
#endif
    packet[18] = 0x40006ff0;
    packet[19] = 0x3b;
    tasks[0] = 0x0a010100;
    tasks[1] = 0x09000200;
    tasks[84] = 0x102;
    tasks[99] = 0x40000180;
    tasks[102] = 0x40007ff0;
    tasks[104] = 16;
    tasks[105] = 2;
}

static void refuse(int timer, uint64_t tick)
{
    uint64_t saved_clock[512];
    memcpy(saved_clock, wait_clock, sizeof wait_clock);
    uint64_t old_packet[20], old_tasks[288], old_interrupt[20];
    memcpy(old_packet, packet, sizeof packet);
    memcpy(old_tasks, tasks, sizeof tasks);
    memcpy(old_interrupt, interrupt, sizeof interrupt);
    assert((timer ? f32(interrupt, clock_state, tick) : request()) == 22);
    ++refusals;
    assert(!memcmp(saved_clock, wait_clock, sizeof wait_clock));
    assert(!memcmp(old_packet, packet, sizeof packet));
    assert(!memcmp(old_tasks, tasks, sizeof tasks));
    assert(!memcmp(old_interrupt, interrupt, sizeof interrupt));
}

static void round_trip(uint64_t rounds)
{
    uint64_t n = 0, ticks = 35;
    initialize(rounds, ticks);
    uint64_t origin = UINT64_C(0xffffffff)-50000;
    while (n < rounds) {
        uint64_t left = rounds-n;
        packet[3] = packet[11] = left;
        packet[14] = 7;
        packet[15] = 0x400001e7;
        if (n == 32) {
            refuse(0, 0);
            assert(tasks[280] == 64);
            return;
        }
        if (n != 0) {
            const int stale[] = {0, 1, 107, 108, 109, 110, 111, 280, 281, 282, 286};
            for (size_t i = 0; i < sizeof stale / sizeof stale[0]; ++i) {
                uint64_t bit = i < 2 ? 1 << 24 : 1;
                tasks[stale[i]] ^= bit;
                refuse(0, 0);
                tasks[stale[i]] ^= bit;
            }
            const int stale_clock[] = {1, 4, 5, 6, 7};
            for (size_t i = 0; i < sizeof stale_clock / sizeof stale_clock[0]; ++i) {
                wait_clock[stale_clock[i]] ^= 1;
                refuse(0, 0);
                wait_clock[stale_clock[i]] ^= 1;
            }
            set_count(wait_clock[3]-1);
            refuse(0, 0);
            set_count(UINT64_MAX-10);
            refuse(0, 0);
            set_count(origin);
            --packet[3];
            refuse(0, 0);
            ++packet[3];
        }
        uint64_t gen = (10+n) << 24;
        assert(tasks[0] == gen+0x10100 && tasks[1] == gen-0x1000000+0x200);
        assert(request() == 0 && tasks[0] == gen+0x101);
        assert(tasks[1] == gen+0x10200 && tasks[280] == 2*n+1);
        assert(packet[0] == 0x102 && packet[2] == 0);
        memcpy(interrupt, packet, sizeof interrupt);
        uint64_t elapsed = 1;
        for (int64_t remaining = (int64_t)left; remaining > 0; remaining -= 10)
            ++elapsed;
        assert(tasks[107] == ticks && tasks[108] == ticks+elapsed);
        assert(tasks[110] == left && tasks[111] == 0);
        assert(device[4] == 1);
        assert(wait_clock[0] == left*1000000 && wait_clock[1] == origin+left*100000);
        assert(wait_clock[2] == origin && wait_clock[3] == origin && wait_clock[4] == origin);
        assert(wait_clock[5] == ticks && wait_clock[6] == ticks && wait_clock[7] == n);
        const int damage[] = {0, 1, 67, 75, 281, 286};
        for (size_t k = 0; k < sizeof damage / sizeof damage[0]; ++k) {
            uint64_t bit = k < 2 ? 1 << 24 : 1;
            tasks[damage[k]] ^= bit;
            refuse(1, ticks);
            tasks[damage[k]] ^= bit;
        }
        uint64_t end = wait_clock[1];
        uint64_t start = ticks;
        unsigned int pre = (rounds+n)%9;
        for (unsigned int i = 0; i <= pre; ++i) {
            assert(interrupt[0] == 0x102 && tasks[111] == 0);
            clock_state[1] = ticks+1;
            uint64_t last = wait_clock[3];
            set_count(last-1);
            refuse(1, ticks);
            set_count(UINT64_MAX-10);
            refuse(1, ticks);
            uint64_t sample = i == pre ? end+(n%2) : end-(pre-i);
            set_count(sample);
            const unsigned int broken[] = {0, 1, 4, 5, 6};
            for (size_t j = 0; j < sizeof broken / sizeof broken[0]; ++j) {
                wait_clock[broken[j]] ^= 1;
                refuse(1, ticks);
                wait_clock[broken[j]] ^= 1;
            }
            assert(f32(interrupt, clock_state, ticks) == 0);
            ++ticks;
            ++deliveries;
            assert(wait_clock[2] == last && wait_clock[3] == sample && wait_clock[6] == ticks);
            assert(wait_clock[7] == n+(i == pre));
        }
        ++accepted;
        assert(wait_clock[5] == start && tasks[108] == ticks);
        assert(wait_clock[8+4*n] == origin && wait_clock[9+4*n] == (pre ? end-1 : origin));
        assert(wait_clock[10+4*n] == end+(n%2) && wait_clock[11+4*n] == ticks);
        for (size_t j = 12+4*n; j < 512; ++j) assert(!wait_clock[j]);
        origin = wait_clock[3]+19;
        set_count(origin);
        assert(interrupt[0] == 0x101 && interrupt[3] == left && interrupt[14] == 0);
        assert(tasks[109] == ticks && tasks[111] == ticks && tasks[286] == rounds);
        assert(tasks[0] == gen+0x1000000+0x10100 && tasks[1] == gen+0x200);
        assert(tasks[281] == gen+0x10100 && tasks[282] == gen+0x10200);
        ++n;
        assert(tasks[280] == 2*n);
        memcpy(packet, interrupt, sizeof packet);
    }
}

int main(void)
{
    assert((uintptr_t)packet == 0x480f60 && (uintptr_t)interrupt == 0x4c0f60);
    assert((uintptr_t)clock_state == 0x4c1500 && (uintptr_t)tasks == 0x4d1700);
    assert((uintptr_t)wait_clock == 0x4d2000);
    void *page = (void *)(uintptr_t)0xfed00000;
    void *mapped = mmap(page, 4096, PROT_READ | PROT_WRITE,
                        MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    assert(mapped == page);
    device = mapped;
    initialize(1, 35);
    device[0] = 0;
    refuse(0, 0);
    initialize(1, 35);
    device[1] = 10000001;
    refuse(0, 0);
    initialize(1, 35);
    device[4] = 1;
    refuse(0, 0);
    for (unsigned int n = 1; n <= 33; ++n)
        round_trip(n);
    assert(munmap(mapped, 4096) == 0);
    printf("%u waits, %u receipts, %u refusals\n", accepted, deliveries, refusals);
    return 0;
}
