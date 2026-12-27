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
WORDS(interrupt, 20);
WORDS(clock_state, 32);

extern uint64_t f65(uint64_t *, size_t, uint64_t, uint64_t);
extern uint64_t f73(uint64_t *, uint64_t *, uint64_t);
static unsigned int rejects, ticks, switches, returns, leaves;
static const uint64_t stacks[4] = {0x40006ff0, 0x40007ff0, 0x40005ff0, 0x40004ff0};
static const uint64_t offsets[4] = {64, 84, 288, 320};
static const unsigned int durations[4] = {4, 2, 1, 1};
static const unsigned int sites[4] = {0x40000780, 0x40000783, 0x40000788, 0x4000078c};

static uint64_t invoke(void)
{
    return f65(packet, sizeof packet, packet[14], UINT64_C(1)<<32);
}

static void refuse(uint64_t *field, unsigned int prior)
{
    uint64_t before[352], live[20], state[32];
    if (field)
        *field ^= 1;
    memcpy(before, tasks, sizeof before);
    memcpy(live, interrupt, sizeof live);
    memcpy(state, clock_state, sizeof state);
    if (f73(interrupt, clock_state, prior) != 22) {
        fprintf(stderr, "accepted %p at %u\n", (void *)field, prior);
        assert(0);
    }
    assert(!memcmp(before, tasks, sizeof before));
    assert(!memcmp(live, interrupt, sizeof live));
    assert(!memcmp(state, clock_state, sizeof state));
    if (field)
        *field ^= 1;
    ++rejects;
}

static void request(uint64_t ip, uint64_t nr, uint64_t arg)
{
    packet[4] = packet[17] = 0x246;
    packet[9] = arg;
    packet[10] = packet[11] = 0;
    packet[12] = packet[15] = ip;
    packet[14] = nr;
}

static void admission(unsigned int rounds)
{
    memset(tasks, 0, sizeof tasks);
    memset(packet, 0, sizeof packet);
    memset(process, 0, sizeof process);
    packet[0] = 0x101;
    packet[1] = 1201;
    packet[2] = 1;
    packet[3] = rounds;
    packet[16] = 0x43;
    packet[18] = stacks[0];
    packet[19] = 0x3b;
    tasks[0] = 0x0a010100;
    tasks[1] = 0x09000200;
    tasks[84] = 0x102;
    tasks[85] = 1112;
    tasks[99] = 0x40000180;
    tasks[100] = 0x43;
    tasks[102] = stacks[1];
    tasks[103] = 0x3b;
    tasks[104] = 16;
    tasks[105] = 2;
    request(0x40000547, 56, 0x50f00);
    packet[10] = stacks[2];
    assert(!invoke() && packet[14] == 3);
    request(0x40000547, 56, 0x50f00);
    packet[10] = stacks[3];
    assert(!invoke() && packet[14] == 4);
}

static void preempt(unsigned int slot, unsigned int point, unsigned int due)
{
    uint64_t fields[] = {0, 2, 3, 4, 5, 6, 8, 9, 10, 11, 12, 13, 14, 15, 16, 18, 19};
    unsigned int other = (slot+1)%4;
    unsigned int prior = point+35;
    interrupt[7] = 1000 + point;
    interrupt[15] = sites[point%4];
    interrupt[17] = 0x10297;
    clock_state[1] = prior+1;
    clock_state[4] = prior+2;
    for (unsigned int i = 0; i < 64; ++i)
        refuse(tasks+i, prior);
    for (unsigned int i = 104; i < 112; ++i)
        refuse(tasks+i, prior);
    for (unsigned int i = 280; i < 288; ++i)
        refuse(tasks+i, prior);
    for (unsigned int i = 308; i < 320; ++i)
        refuse(tasks+i, prior);
    for (unsigned int i = 340; i < 352; ++i)
        refuse(tasks+i, prior);
    for (unsigned int i = 0; i < sizeof fields / sizeof fields[0]; ++i)
        refuse(interrupt+fields[i], prior);
    refuse(clock_state+1, prior);
    refuse(clock_state+4, prior);
    refuse(NULL, prior+1);
    refuse(NULL, prior-1);
    refuse(NULL, 83);
    interrupt[7] = 1;
    refuse(interrupt+7, prior);
    interrupt[7] = 1000 + point;
    uint64_t last = interrupt[17];
    interrupt[17] = 0x202;
    refuse(interrupt+17, prior);
    interrupt[17] = last;
    if (due) {
        refuse(tasks+offsets[other], prior);
        refuse(tasks+offsets[other]+15, prior);
        refuse(tasks+offsets[other]+18, prior);
    }
    uint64_t before[352], live[20], state[32];
    memcpy(before, tasks, sizeof before);
    memcpy(live, interrupt, sizeof live);
    memcpy(state, clock_state, sizeof state);
    assert(!f73(interrupt, clock_state, prior));
    assert(!memcmp(state, clock_state, sizeof state));
    ++ticks;
    before[313] = 0x54520001+point;
    if (due) {
        before[280]++;
        before[slot == 3 ? 340 : 281+slot] = before[slot];
        before[slot] -= 65536;
        before[other] += 0x1010000;
        memcpy(before+offsets[slot], live, sizeof live);
        memcpy(live, before+offsets[other], sizeof live);
        live[2] = point < 7 ? 1 : 2;
        ++switches;
    }
    assert(!memcmp(live, interrupt, sizeof live));
    assert(!memcmp(before, tasks, sizeof before));
}

static void run(unsigned int rounds)
{
    unsigned int elapsed = 0;
    admission(rounds);
    for (unsigned int step = 0; step <= rounds*4; ++step) {
        unsigned int slot = step%4;
        unsigned int id = slot+1;
        unsigned int iter = step/4;
        if (step == 1)
            packet[3] = rounds;
        if (step == 2 || step == 3)
            packet[0] = 0x100+id;
        if (iter >= 2 && iter < rounds) {
            assert(packet[2] == 2 && packet[7]);
            packet[2] = 1;
            packet[7] = 0;
            ++returns;
        }
        assert(packet[18] == stacks[slot] && packet[2] == 1);
        assert(packet[0] == 0x100+id && packet[3] == rounds && packet[6] == iter);
        assert(tasks[280] == step);
        request(0x400005c7, 186, 0);
        assert(!invoke() && packet[14] == id);
        if (step == rounds*4)
            break;
        packet[6]++;
        if (iter && iter+1 < rounds) {
            packet[9] = id;
            packet[14] = 0;
            memcpy(interrupt, packet, sizeof interrupt);
            for (unsigned int i = 0; i < durations[slot]; ++i)
                preempt(slot, elapsed++, i+1 == durations[slot]);
            memcpy(packet, interrupt, sizeof interrupt);
        } else {
            int leave = slot && iter+1 == rounds;
            request(leave ? 0x40000687 : 0x40000647, leave ? 60 : 24, id);
            assert(!invoke());
            leaves += leave;
        }
    }
    assert(elapsed == 8*(rounds-2));
    request(0x40000707, 231, 42);
    assert(invoke() == (UINT64_C(1)<<32));
    process[0] = 1;
    process[1] = 42;
    process[2] = 231;
    assert(f65(packet, sizeof packet, packet[14], 16) == 16);
    for (unsigned int i = 0; i < 4; ++i)
        assert((tasks[i] & 0xffffff) == ((i+1)<<8 | 128));
}

int main(void)
{
    run(3);
    run(5);
    run(8);
    printf("%u ticks, %u switches, %u resumes, %u exits, %u refusals\n",
           ticks, switches, returns, leaves, rejects);
}
