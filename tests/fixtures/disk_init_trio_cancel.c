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
WORDS(process, 4);
WORDS(tasks, 320);

WORDS(clock_state, 32);
WORDS(interrupt, 20);
extern uint64_t f73(uint64_t *, uint64_t *, uint64_t);
extern uint64_t f65(uint64_t *, size_t, uint64_t, uint64_t);
static const uint64_t ordinary = UINT64_C(1)<<32;
static const uint64_t typed = UINT64_C(2)<<32;
static const uint64_t stacks[3] = {0x40006ff0, 0x40007ff0, 0x40005ff0};
static unsigned int rejects, ticks, timed_stops, plain_stops, past;

static uint64_t invoke(uint64_t phase)
{
    return f65(packet, sizeof packet, packet[14], phase);
}

static void reject(uint64_t *field, uint64_t phase)
{
    uint64_t before[320], live[20], log[4], clock[32];
    if (field)
        *field ^= 1;
    memcpy(before, tasks, sizeof before);
    memcpy(live, packet, sizeof live);
    memcpy(log, process, sizeof log);
    memcpy(clock, clock_state, sizeof clock);
    if (invoke(phase) != 22) {
        fprintf(stderr, "accepted %p at %lu\n", (void *)field, tasks[280]);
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

static void refusals(uint64_t phase)
{
    for (unsigned int i = 0; i < 64; ++i)
        reject(tasks+i, phase);
    for (unsigned int i = 64; i < 84; ++i)
        if (i != 65)
            reject(tasks+i, phase);
    for (unsigned int i = 104; i < 112; ++i)
        if (i != 108)
            reject(tasks+i, phase);
    for (unsigned int i = 280; i < 288; ++i)
        reject(tasks+i, phase);
    for (unsigned int i = 308; i < 320; ++i)
        reject(tasks+i, phase);
    for (unsigned int i = 0; i < 20; ++i)
        if (i != 15)
            reject(packet+i, phase);
    for (unsigned int i = 0; i < 4; ++i)
        reject(process+i, phase);
    uint64_t duration = tasks[108];
    tasks[108] = 60000001;
    reject(NULL, phase);
    tasks[108] = duration;
    reject(clock_state+1, phase);
    reject(NULL, phase+1);
}

static void run(unsigned int rounds, uint64_t ns, unsigned int at, unsigned int span)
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
    unsigned int start = 35+7*(rounds-2);
    memset(process, 0, sizeof process);
    clock_state[1] = start;
    clock_state[4] = start+1;
    request(0x40000647, 202, 0x600000, 128, target);
    uint64_t input = typed + target;
    if (ns) {
        input = (UINT64_C(1)<<62) + (ns<<32) + target;
        packet[5] = 0x600008;
    }
    assert(!invoke(input));
    assert(tasks[0] == held[0]-65536+1 && tasks[1] == held[1]);
    assert(tasks[280] == target && tasks[310] == target && tasks[311] == held[0]);
    assert(tasks[314] == 0x46555458 && tasks[315] == held[0] && tasks[319] == 1);
    assert(!tasks[111] && !tasks[78]);
    if (ns) {
        assert(tasks[107] == start && tasks[108] == ns && tasks[109] == start+span);
        assert(tasks[110] == start && tasks[69] == 0x600008);
        ++timed_stops;
    } else {
        assert(!tasks[107] && !tasks[108] && !tasks[109] && !tasks[110] && !tasks[69]);
        ++plain_stops;
    }
    memcpy(interrupt, packet, sizeof interrupt);
    interrupt[2] = 1;
    interrupt[15] = 0x40000900;
    for (unsigned int delta = 1; delta <= at; ++delta) {
        uint64_t prior = start+delta-1;
        interrupt[7] = 1000*delta;
        clock_state[1] = prior+1;
        clock_state[4] = prior+2;
        assert(!f73(interrupt, clock_state, prior));
        assert(tasks[110] == prior+1 && !tasks[111] && !tasks[78]);
        assert(tasks[0] == held[0]-65536+1 && tasks[1] == held[1]);
        ++ticks;
    }
    assert(packet[0] == 0x102 && packet[6] == rounds-1 && packet[18] == stacks[1]);
    packet[1] = 1;
    request(0x40000707, 231, 42, 0, 0);
    uint64_t expected[320], live[20];
    memcpy(expected, tasks, sizeof expected);
    memcpy(live, packet, sizeof live);
    refusals(ordinary);
    reject(NULL, 16);
    assert(invoke(ordinary) == ordinary);
    assert(!memcmp(expected, tasks, sizeof tasks) && !memcmp(live, packet, sizeof live));
    process[0] = 1;
    process[1] = 42;
    process[2] = 231;
    refusals(16);
    reject(NULL, ordinary);
    expected[111] = 3;
    expected[286] = 42;
    expected[287] = 231;
    expected[312] = held[1];
    expected[314] = 2;
    for (unsigned int i = 0; i < 3; ++i) {
        expected[315+i] = tasks[i];
        expected[i] = (tasks[i] & ~UINT64_C(65537)) | 128;
    }
    expected[318] = 2;
    expected[319] = 0x47524f55;
    assert(invoke(16) == 16);
    assert(!memcmp(expected, tasks, sizeof tasks) && !memcmp(live, packet, sizeof live));
    reject(NULL, 16);
    reject(NULL, ordinary);
    request(0x40000647, 202, 0x600000, 129, 1);
    reject(NULL, typed+target);
    if (ns) {
        uint64_t prior = clock_state[1];
        clock_state[1] = prior+1;
        clock_state[4] = prior+2;
        memcpy(live, interrupt, sizeof live);
        assert(f73(interrupt, clock_state, prior) == 22);
        assert(!memcmp(expected, tasks, sizeof tasks) && !memcmp(live, interrupt, sizeof live));
        ++past;
    }
}

int main(void)
{
    const unsigned int goals[3] = {3, 5, 8};
    for (unsigned int i = 0; i < 3; ++i) {
        run(goals[i], 0, 0, 0);
        for (unsigned int band = 0; band < 6; ++band) {
            unsigned int span = band+2;
            for (unsigned int at = 0; at < span; ++at) {
                run(goals[i], band*10000000+1, at, span);
                run(goals[i], (band+1)*10000000, at, span);
            }
        }
    }
    printf("%u plain, %u timed, %u prior ticks, %u late ticks, %u refusals\n",
           plain_stops, timed_stops, ticks, past, rejects);
}
