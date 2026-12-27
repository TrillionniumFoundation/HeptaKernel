/* SPDX-License-Identifier: GPL-2.0-only */
/* Independent host trial of the HIA routing, ready set and frame decisions. */
#include <assert.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

#define WORDS(name, n) \
    static uint64_t name[n] __attribute__((section("." #name), aligned(8)))
WORDS(packet, 20);
WORDS(tasks, 320);

extern uint64_t f65(uint64_t *, size_t, uint64_t, uint64_t);
static const uint64_t ordinary = UINT64_C(1)<<32;
static const uint64_t typed = UINT64_C(2)<<32;
static const uint64_t stacks[3] = {0x40006ff0, 0x40007ff0, 0x40005ff0};
static unsigned int rejects, waits, misses, wakes, no_waiter;

static uint64_t invoke(uint64_t phase)
{
    return f65(packet, sizeof packet, packet[14], phase);
}

static void reject(uint64_t *field, uint64_t phase)
{
    uint64_t before[320], live[20];
    if (field)
        *field ^= 2;
    memcpy(before, tasks, sizeof before);
    memcpy(live, packet, sizeof live);
    if (invoke(phase) != 22) {
        fprintf(stderr, "accepted %p at %lu\n", (void *)field, tasks[280]);
        assert(0);
    }
    assert(!memcmp(before, tasks, sizeof before));
    assert(!memcmp(live, packet, sizeof live));
    if (field)
        *field ^= 2;
    ++rejects;
}

static void trial(uint64_t seen)
{
    for (unsigned int i = 0; i < 64; ++i)
        reject(tasks+i, seen);
    for (unsigned int i = 104; i < 112; ++i)
        reject(tasks+i, seen);
    for (unsigned int i = 280; i < 288; ++i)
        reject(tasks+i, seen);
    for (unsigned int i = 308; i < 320; ++i)
        reject(tasks+i, seen);
    for (unsigned int i = 0; i < 20; ++i)
        if (i != 14 && i != 15)
            reject(packet+i, seen);
    reject(NULL, seen+1);
    reject(NULL, seen-1);
    reject(NULL, ordinary);
}

static void request(uint64_t pc, uint64_t nr, uint64_t a, uint64_t b, uint64_t c)
{
    packet[2] = 1;
    packet[4] = packet[17] = 0x246;
    packet[7] = 0;
    packet[9] = a;
    packet[10] = b;
    packet[11] = c;
    packet[12] = packet[15] = pc;
    packet[14] = nr;
}

static void run(unsigned int rounds, int mismatch)
{
    uint64_t held[3] = {
        ((uint64_t)(9+rounds)<<24) | 0x10100,
        ((uint64_t)(9+rounds)<<24) | 0x10200,
        ((uint64_t)(1+rounds)<<24) | 0x10300,
    };
    uint64_t count = 3*(rounds-1);
    uint64_t target = count+1;
    memset(tasks, 0, sizeof tasks);
    memset(packet, 0, sizeof packet);
    tasks[0] = held[0];
    tasks[1] = held[1]-0x1010000;
    tasks[2] = held[2]-0x1010000;
    tasks[104] = 16;
    tasks[105] = 2;
    tasks[280] = count;
    for (unsigned int i = 0; i < 3; ++i) {
        tasks[281+i] = held[i]-0x1000000;
        packet[0] = 0x101+i;
        packet[1] = 2;
        packet[2] = 1;
        packet[3] = rounds;
        packet[4] = 0x246;
        packet[6] = rounds-1;
        packet[7] = 4096;
        packet[9] = i+1;
        packet[12] = 0x400005c7;
        packet[15] = 0x40000780;
        packet[16] = 0x43;
        packet[17] = 0x10297;
        packet[18] = stacks[i];
        packet[19] = 0x3b;
        memcpy(tasks+(i == 0 ? 64 : i == 1 ? 84 : 288), packet, sizeof packet);
    }
    tasks[308] = 0x5452494f;
    tasks[309] = rounds;
    tasks[310] = target;
    tasks[311] = held[0];
    tasks[313] = 0x54520000 + 7*(rounds-2);
    memcpy(packet, tasks+64, sizeof packet);
    packet[6] = rounds;
    request(0x40000647, 202, 0x600000, 128, target+mismatch);
    trial(typed+target);
    reject(tasks+84+15, typed+target);
    reject(tasks+84+18, typed+target);
    assert(!invoke(typed+target));
    if (mismatch) {
        assert(packet[14] == UINT64_MAX-10 && tasks[0] == held[0]);
        reject(NULL, typed+target);
        request(0x40000647, 24, 1, 0, 0);
        assert(!invoke(ordinary));
        ++misses;
    } else {
        ++waits;
    }
    assert(tasks[0] == held[0]-65536+!mismatch);
    for (unsigned int i = 1; i <= 2; ++i) {
        assert(tasks[i] == held[i]);
        assert(packet[0] == 0x101+i && packet[2] == 2 && packet[7] == 4096);
        request(0x40000647, 202, 0x600000, 129, 1);
        uint64_t seen = typed+target+i-1;
        trial(seen);
        reject(tasks+64+18, seen);
        reject(tasks+64+15, seen);
        assert(!invoke(seen));
        assert(packet[14] == (i == 1 && !mismatch));
        assert(tasks[0] == held[0]-65536);
        assert(tasks[315+i] == held[i]);
        if (packet[14])
            ++wakes;
        else
            ++no_waiter;
        reject(NULL, seen);
        request(0x400005c7, 186, 0, 0, 0);
        assert(!invoke(ordinary) && packet[14] == i+1);
        packet[6] = rounds;
        request(0x40000687, 60, i+1, 0, 0);
        assert(!invoke(ordinary));
        assert(tasks[i] == held[i]-65536+128);
    }
    assert(packet[0] == 0x101 && packet[18] == stacks[0] && !packet[14]);
    assert(packet[9] == (mismatch ? 1 : 0x600000));
    assert(tasks[0] == held[0]+0x1000000);
    assert(tasks[314] == (mismatch ? 0x46555445 : 0x46555458));
    assert(tasks[315] == held[0] && tasks[318] == target && tasks[319] == 3);
    request(0x400005c7, 186, 0, 0, 0);
    assert(!invoke(ordinary) && packet[14] == 1);
}

int main(void)
{
    unsigned int budgets[3] = {3, 5, 8};
    for (unsigned int i = 0; i < 3; ++i) {
        run(budgets[i], 0);
        run(budgets[i], 1);
    }
    printf("%u waits, %u compares, %u wakes, %u empty, %u refusals\n",
           waits, misses, wakes, no_waiter, rejects);
}
