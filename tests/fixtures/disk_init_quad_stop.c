/* SPDX-License-Identifier: GPL-2.0-only */
/* Independent host trial of the HIA routing, ready set and frame decisions. */
#include <assert.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

#define WORDS(name, n) \
    static uint64_t name[n] __attribute__((section("." #name), aligned(8)))
WORDS(process, 4);
WORDS(packet, 20);
WORDS(tasks, 352);
WORDS(clock_state, 32);

extern uint64_t f65(uint64_t *, size_t, uint64_t, uint64_t);
static const uint64_t preflight = UINT64_C(1)<<32;
static const uint64_t stacks[4] = {0x40006ff0, 0x40007ff0, 0x40005ff0, 0x40004ff0};
static unsigned int groups, rejects;

static uint64_t invoke(uint64_t phase)
{
    return f65(packet, sizeof packet, 231, phase);
}

static void reject(uint64_t *field, uint64_t phase)
{
    uint64_t before[352], live[20], log[4], clock[32];
    if (field)
        *field ^= 1;
    memcpy(before, tasks, sizeof before);
    memcpy(live, packet, sizeof live);
    memcpy(log, process, sizeof log);
    memcpy(clock, clock_state, sizeof clock);
    if (invoke(phase) != 22) {
        fprintf(stderr, "accepted %p under phase %lu\n", (void *)field, phase);
        assert(0);
    }
    assert(!memcmp(before, tasks, sizeof before));
    assert(!memcmp(live, packet, sizeof live));
    assert(!memcmp(log, process, sizeof log));
    assert(!memcmp(clock, clock_state, sizeof clock));
    if (field)
        *field ^= 1;
    ++rejects;
}

static void refusals(uint64_t phase)
{
    for (unsigned int i = 0; i < 64; ++i)
        reject(tasks+i, phase);
    for (unsigned int i = 104; i < 112; ++i)
        reject(tasks+i, phase);
    for (unsigned int i = 280; i < 288; ++i)
        reject(tasks+i, phase);
    for (unsigned int i = 308; i < 320; ++i)
        reject(tasks+i, phase);
    for (unsigned int i = 340; i < 352; ++i)
        reject(tasks+i, phase);
    for (unsigned int i = 0; i < 20; ++i)
        if (i != 15)
            reject(packet+i, phase);
    for (unsigned int i = 0; i < 4; ++i)
        reject(process+i, phase);
    reject(clock_state+1, phase);
    reject(NULL, phase+1);
}

static void run(unsigned int goal, unsigned int round, unsigned int slot)
{
    unsigned int turn = 4*round+slot;
    unsigned int elapsed = 0;
    unsigned int duration[4] = {4, 2, 1, 1};
    memset(tasks, 0, sizeof tasks);
    memset(packet, 0, sizeof packet);
    memset(process, 0, sizeof process);
    tasks[0] = 0x0a010100;
    tasks[1] = 0x09000200;
    tasks[2] = 0x01000300;
    tasks[3] = 0x01000400;
    for (unsigned int i = 0; i < turn; ++i) {
        unsigned int id = i%4;
        if (i >= 4)
            elapsed += duration[id];
        tasks[id == 3 ? 340 : 281+id] = tasks[id];
        tasks[id] -= 65536;
        tasks[(i+1)%4] += 0x1010000;
    }
    clock_state[1] = 35+elapsed;
    tasks[104] = 16;
    tasks[105] = 2;
    tasks[280] = turn;
    tasks[308] = 0x51554144;
    tasks[309] = goal;
    tasks[310] = turn+1;
    tasks[311] = tasks[slot];
    tasks[313] = elapsed ? 0x54520000+elapsed : 0;
    packet[0] = 0x101+slot;
    packet[1] = 1;
    packet[2] = 1;
    packet[3] = goal;
    packet[4] = 0x246;
    packet[6] = round;
    packet[9] = 42;
    packet[12] = 0x40000707;
    packet[14] = 231;
    packet[15] = 0x40000707;
    packet[16] = 0x43;
    packet[17] = 0x246;
    packet[18] = stacks[slot];
    packet[19] = 0x3b;

    uint64_t expected[352], request[20];
    memcpy(expected, tasks, sizeof expected);
    memcpy(request, packet, sizeof request);
    refusals(preflight);
    reject(NULL, 16);
    assert(invoke(preflight) == preflight);
    assert(!memcmp(expected, tasks, sizeof tasks));
    assert(!memcmp(request, packet, sizeof packet));
    process[0] = 1;
    process[1] = 42;
    process[2] = 231;
    refusals(16);
    reject(NULL, preflight);
    expected[286] = 42;
    expected[287] = 231;
    expected[312] = tasks[slot];
    expected[314] = slot+1;
    for (unsigned int i = 0; i < 4; ++i) {
        expected[i == 3 ? 341 : 315+i] = tasks[i];
        expected[i] = (tasks[i] & ~UINT64_C(65536)) | 128;
    }
    expected[318] = 3;
    expected[319] = 0x47524f55;
    assert(invoke(16) == 16);
    assert(!memcmp(expected, tasks, sizeof tasks));
    assert(!memcmp(request, packet, sizeof packet));
    reject(NULL, 16);
    reject(NULL, preflight);
    ++groups;
}

int main(void)
{
    const unsigned int bounds[3] = {3, 5, 8};
    for (unsigned int i = 0; i < 3; ++i)
        for (unsigned int round = 1; round+1 < bounds[i]; ++round)
            for (unsigned int slot = 0; slot < 4; ++slot)
                run(bounds[i], round, slot);
    printf("%u groups, %u sibling retirements, %u refusals\n", groups, groups*3, rejects);
}
