/* SPDX-License-Identifier: GPL-2.0-only */
/* Numeric host trials of the guest HIA, using a test-only third export. */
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

extern uint64_t f31(uint64_t *, uint64_t, uint64_t, uint64_t);
extern uint64_t f32(uint64_t *, uint64_t *, uint64_t);

static uint64_t request(void)
{
    return f31(packet, sizeof packet, 7, UINT64_C(1) << 32);
}

static void initialize(uint64_t ms, uint64_t start)
{
    memset(tasks, 0, sizeof tasks);
    memset(interrupt, 0, sizeof interrupt);
    memset(packet, 0, sizeof packet);
    clock_state[1] = start;
    packet[0] = 0x101;
    packet[2] = 1;
    packet[11] = ms;
    packet[14] = 7;
    packet[15] = 0x400001e7;
    packet[16] = 0x43;
    packet[17] = 0x246;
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
    uint64_t old_packet[20], old_tasks[288], old_interrupt[20];
    memcpy(old_packet, packet, sizeof packet);
    memcpy(old_tasks, tasks, sizeof tasks);
    memcpy(old_interrupt, interrupt, sizeof interrupt);
    assert((timer ? f32(interrupt, clock_state, tick) : request()) == 22);
    assert(!memcmp(old_packet, packet, sizeof packet));
    assert(!memcmp(old_tasks, tasks, sizeof tasks));
    assert(!memcmp(old_interrupt, interrupt, sizeof interrupt));
}

static void round_trip(uint64_t rounds)
{
    uint64_t n = 0, ticks = 35;
    initialize(rounds, ticks);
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
        const int damage[] = {0, 1, 67, 75, 281, 286};
        for (size_t k = 0; k < sizeof damage / sizeof damage[0]; ++k) {
            uint64_t bit = k < 2 ? 1 << 24 : 1;
            tasks[damage[k]] ^= bit;
            refuse(1, ticks);
            tasks[damage[k]] ^= bit;
        }
        for (uint64_t i = 0; i < elapsed; ++i) {
            assert(interrupt[0] == 0x102 && tasks[111] == 0);
            clock_state[1] = ticks+1;
            assert(f32(interrupt, clock_state, ticks) == 0);
            ++ticks;
        }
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
    for (unsigned int n = 1; n <= 33; ++n)
        round_trip(n);
    puts("560 waits, 6324 stale arm and 3360 stale wake refusals, 1 round limit");
}
