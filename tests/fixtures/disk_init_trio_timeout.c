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

WORDS(clock_state, 32);
WORDS(interrupt, 20);
extern uint64_t f73(uint64_t *, uint64_t *, uint64_t);
extern uint64_t f65(uint64_t *, size_t, uint64_t, uint64_t);
static const uint64_t ordinary = UINT64_C(1)<<32;
static const uint64_t typed = UINT64_C(2)<<32;
static const uint64_t stacks[3] = {0x40006ff0, 0x40007ff0, 0x40005ff0};
static unsigned int rejects, ticks, late, wins, expirations;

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

static void reject_tick(uint64_t *field, uint64_t prior)
{
    uint64_t before[320], live[20], c[32];
    *field ^= 1;
    memcpy(before, tasks, sizeof before);
    memcpy(live, interrupt, sizeof live);
    memcpy(c, clock_state, sizeof c);
    if (f73(interrupt, clock_state, prior) != 22) {
        fprintf(stderr, "accepted event %p at %lu\n", (void *)field, prior);
        assert(0);
    }
    assert(!memcmp(before, tasks, sizeof before));
    assert(!memcmp(live, interrupt, sizeof live));
    assert(!memcmp(c, clock_state, sizeof c));
    *field ^= 1;
    ++rejects;
}

static void complete(void)
{
    uint64_t before[320], live[20];
    uint64_t prior = clock_state[1];
    clock_state[1]++;
    clock_state[4] = prior+2;
    memcpy(before, tasks, sizeof before);
    memcpy(live, interrupt, sizeof live);
    assert(!f73(interrupt, clock_state, prior));
    assert(!memcmp(before, tasks, sizeof before));
    assert(!memcmp(live, interrupt, sizeof live));
    ++late;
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
    uint64_t timed = (UINT64_C(1)<<62) + (ns<<32) + target;
    uint64_t no_delay = (UINT64_C(1)<<62) + target;
    int expired = at == span;
    clock_state[1] = start;
    clock_state[4] = start+1;
    request(0x40000647, 202, 0x600000, 128, target);
    packet[5] = 0x600008;
    reject(NULL, no_delay);
    reject(NULL, no_delay+(UINT64_C(60000001)<<32));
    reject(clock_state+1, timed);
    reject(packet+5, timed);
    reject(packet+10, timed);
    reject(tasks+107, timed);
    assert(!invoke(timed));
    assert(tasks[0] == held[0]-65536+1 && tasks[1] == held[1]);
    assert(tasks[107] == start && tasks[108] == ns && tasks[109] == start+span);
    assert(tasks[110] == start && !tasks[111]);
    assert(tasks[69] == 0x600008 && !tasks[78]);
    memcpy(interrupt, packet, sizeof interrupt);
    interrupt[2] = 1;
    interrupt[15] = 0x40000900;
    for (unsigned int delta = 1; delta <= at; ++delta) {
        uint64_t prior = start+delta-1;
        interrupt[7] = 1000*delta;
        clock_state[1] = prior+1;
        clock_state[4] = prior+2;
        const unsigned int fields[] = {
            0, 1, 2, 64, 69, 78, 79, 82, 104, 105, 106, 107, 109, 110, 111,
            280, 281, 286, 287, 308, 309, 310, 311, 312, 313, 314, 315, 319,
        };
        for (unsigned int j = 0; j < sizeof fields/sizeof fields[0]; ++j)
            reject_tick(tasks+fields[j], prior);
        reject_tick(interrupt, prior);
        reject_tick(interrupt+15, prior);
        reject_tick(interrupt+18, prior);
        reject_tick(clock_state+1, prior);
        reject_tick(clock_state+4, prior);
        assert(!f73(interrupt, clock_state, prior));
        assert(tasks[110] == prior+1 && tasks[111] == (delta == span ? 2 : 0));
        assert(tasks[78] == (delta == span ? UINT64_MAX-109 : 0));
        assert(interrupt[2] == (delta == span ? 2 : 1));
        assert(tasks[0] == held[0]-65536+(delta != span));
        ++ticks;
    }
    if (expired) {
        ++expirations;
        complete();
    } else {
        ++wins;
    }
    for (unsigned int i = 1; i <= 2; ++i) {
        assert(tasks[i] == held[i]);
        assert(packet[0] == 0x101+i && packet[2] == 2 && packet[7] == 4096);
        request(0x40000647, 202, 0x600000, 129, 1);
        uint64_t seen = typed+target+i-1;
        packet[5] = 0;
        reject(tasks+109, seen);
        reject(tasks+111, seen);
        reject(tasks+64+18, seen);
        reject(tasks+64+15, seen);
        assert(!invoke(seen));
        assert(packet[14] == (i == 1 && !expired));
        assert(tasks[0] == held[0]-65536);
        assert(tasks[315+i] == held[i]);
        assert(tasks[111] == (expired ? 2 : 1));
        reject(NULL, seen);
        complete();
        request(0x400005c7, 186, 0, 0, 0);
        assert(!invoke(ordinary) && packet[14] == i+1);
        packet[6] = rounds;
        request(0x40000687, 60, i+1, 0, 0);
        assert(!invoke(ordinary));
        assert(tasks[i] == held[i]-65536+128);
    }
    assert(packet[0] == 0x101 && packet[18] == stacks[0] && packet[14] == (expired ? UINT64_MAX-109 : 0));
    assert(packet[5] == 0x600008 && packet[9] == 0x600000);
    assert(tasks[0] == held[0]+0x1000000);
    assert(tasks[314] == 0x46555458);
    assert(tasks[315] == held[0] && tasks[318] == target && tasks[319] == 3);
    packet[5] = 0;
    request(0x400005c7, 186, 0, 0, 0);
    assert(!invoke(ordinary) && packet[14] == 1);
    complete();
}

int main(void)
{
    for (unsigned int band = 0; band < 6; ++band) {
        unsigned int nanos[] = {band*10000000+1, (band+1)*10000000-1, (band+1)*10000000};
        unsigned int goals[] = {3, 5, 8};
        for (unsigned int i = 0; i < 3; ++i) {
            unsigned int span = band+2;
            for (unsigned int at = 0; at <= span; ++at)
                run(goals[i], nanos[i], at, span);
        }
    }
    printf("%u wins, %u expirations, %u ticks, %u late, %u refusals\n",
           wins, expirations, ticks, late, rejects);
}
