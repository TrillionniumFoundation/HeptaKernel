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

static void wait_for(uint64_t ms, uint64_t start)
{
    initialize(ms, start);
    assert(request() == 0);
    if (!ms) {
        assert(packet[14] == 0 && tasks[107] == 0 && tasks[0] == 0x0a010100);
        return;
    }
    unsigned int delta = 1;
    for (uint64_t left = ms; left > 0; left = left > 10 ? left-10 : 0)
        ++delta;
    const uint64_t until = start + delta;
    assert(tasks[107] == start && tasks[108] == until && tasks[110] == ms);
    assert(packet[0] == 0x102 && packet[2] == 0);
    memcpy(interrupt, packet, sizeof packet);
    for (uint64_t tick = start; tick < until; ++tick) {
        assert(tasks[0] == 0x0a000101 && tasks[1] == 0x0a010200);
        assert(tasks[109] == tick && tasks[111] == 0);
        assert(interrupt[0] == 0x102);
        clock_state[1] = tick+1;
        assert(f32(interrupt, clock_state, tick) == 0);
    }
    assert(tasks[0] == 0x0b010100 && tasks[1] == 0x0a000200);
    assert(tasks[109] == until && tasks[111] == until);
    assert(!memcmp(interrupt, tasks+64, sizeof interrupt) && interrupt[14] == 0);
    assert(f32(interrupt, clock_state, until) == 0 && tasks[111] == until);
}

int main(void)
{
    assert((uintptr_t)packet == 0x480f60 && (uintptr_t)interrupt == 0x4c0f60);
    assert((uintptr_t)clock_state == 0x4c1500 && (uintptr_t)tasks == 0x4d1700);
    for (unsigned int ms = 0; ms <= 60; ++ms)
        wait_for(ms, 35);
    wait_for(60, UINT64_MAX-8);
    initialize(60, UINT64_MAX-7);
    refuse(0, 0);
    initialize(60, 0);
    refuse(0, 0);
    initialize(61, 35);
    refuse(0, 0);
    initialize(UINT64_MAX, 35);
    refuse(0, 0);
    const int fields[] = {0, 2, 9, 10, 15, 18};
    for (size_t i = 0; i < sizeof fields / sizeof fields[0]; ++i) {
        initialize(11, 35);
        packet[fields[i]] ^= 1;
        refuse(0, 0);
    }
    const int rows[] = {0, 1, 64, 66, 78, 79, 80, 81, 82, 83, 107, 108, 109, 110, 280, 281};
    for (size_t i = 0; i < sizeof rows / sizeof rows[0]; ++i) {
        initialize(11, 35);
        assert(request() == 0);
        memcpy(interrupt, packet, sizeof packet);
        clock_state[1] = 36;
        tasks[rows[i]] ^= 1;
        refuse(1, 35);
    }
    initialize(11, 35);
    assert(request() == 0);
    memcpy(interrupt, packet, sizeof packet);
    clock_state[1] = 36;
    refuse(1, 34);
    refuse(1, 36);
    interrupt[18] ^= 1;
    refuse(1, 35);
    puts("62 model matches, 10 request refusals, 19 timer refusals");
}
