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
WORDS(interrupt, 20);
extern uint64_t f46(uint64_t *, uint64_t *, uint64_t);
static unsigned int ticks, late, wins, expirations;
static unsigned char user[4096] __attribute__((section(".views")));
static unsigned char context[122880] __attribute__((section(".views")));
static int calls;

extern uint32_t native_disk_init_yield_adapter(
    uint64_t *, size_t, void *, size_t, void *, size_t);
extern uint64_t native_disk_init_yield(uint64_t *, size_t, uint64_t, uint64_t);

uint32_t native_disk_init_usercopy_frame(
    uint64_t *f, size_t nf, void *u, size_t nu, void *c, size_t nc)
{
    assert(f == packet && u == user && c == context);
    assert(nf == sizeof packet && nu == sizeof user && nc == sizeof context);
    ++calls;
    assert(f[14] == 231 && f[9] == 42);
    process[0] = 1;
    process[1] = f[9];
    process[2] = f[14];
    return 16;
}

static uint32_t invoke(void)
{
    return native_disk_init_yield_adapter(
        packet, sizeof packet, user, sizeof user, context, sizeof context);
}


static unsigned int refusals;


static unsigned int handoffs, exits, identities, waits, mismatches, total, empty;
static const uint64_t stacks[4] = {0x40006ff0, 0x40007ff0, 0x40005ff0, 0x40004ff0};

static void reject(uint64_t *field)
{
    uint64_t before[352], expected[20], prior[4];
    if (field)
        *field ^= 1;
    memcpy(before, tasks, sizeof before);
    memcpy(expected, packet, sizeof expected);
    memcpy(prior, process, sizeof prior);
    uint32_t result = invoke();
    if (result != 22 || calls) {
        fprintf(stderr, "accepted %p at %lu with %u\n", (void *)field, tasks[280], result);
        assert(0);
    }
    assert(!memcmp(before, tasks, sizeof before));
    assert(!memcmp(expected, packet, sizeof packet));
    assert(!memcmp(prior, process, sizeof prior));
    if (field)
        *field ^= 1;
    ++refusals;
}

#define REFUSE_FIELDS(buf, ...) do { \
    const unsigned int list[] = {__VA_ARGS__}; \
    for (size_t j = 0; j < sizeof list / sizeof list[0]; ++j) \
        reject(buf + list[j]); \
} while (0)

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
    uint64_t expected[352];
    memset(tasks, 0, sizeof tasks);
    memset(packet, 0, sizeof packet);
    memset(process, 0, sizeof process);
    calls = 0;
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
    memcpy(expected, tasks, sizeof expected);
    for (unsigned int i = 0; i < 2; ++i) {
        request(0x40000547, 56, 0x50f00);
        packet[10] = stacks[i];
        assert(invoke() == 0 && packet[14] == UINT64_MAX-21);
        assert(!memcmp(tasks, expected, sizeof expected));
    }
    request(0x40000547, 56, 0x50f00);
    packet[10] = stacks[2];
    REFUSE_FIELDS(packet, 0, 2, 4, 5, 6, 7, 9, 11, 12, 14, 16, 17, 18, 19);
    REFUSE_FIELDS(tasks, 0, 1, 84, 86, 99, 100, 102, 103, 104, 105);
    for (size_t i = 2; i < 64; ++i)
        reject(tasks+i);
    for (size_t i = 280; i < 320; ++i)
        reject(tasks+i);
    uint64_t original = packet[3];
    for (size_t i = 0; i < 2; ++i) {
        packet[3] = (i ? 9 : 0) ^ 1;
        reject(packet+3);
    }
    packet[3] = original;
    memcpy(expected+288, packet, sizeof packet);
    expected[288+14] = 0;
    expected[288+18] = stacks[2];
    expected[2] = 0x01000300;
    expected[308] = 0x5452494f;
    expected[309] = rounds;
    assert(invoke() == 0 && !calls && packet[14] == 3);
    assert(!memcmp(tasks, expected, sizeof expected));

    for (size_t i = 0; i < 3; ++i) {
        request(0x40000547, 56, 0x50f00);
        packet[10] = stacks[i];
        assert(invoke() == 0 && packet[14] == UINT64_MAX-21);
        assert(!memcmp(tasks, expected, sizeof expected));
    }
    request(0x40000547, 56, 0x50f00);
    packet[10] = stacks[3];
    REFUSE_FIELDS(packet, 0, 2, 3, 4, 5, 6, 7, 9, 11, 12, 14, 16, 17, 18, 19);
    REFUSE_FIELDS(tasks, 84, 86, 99, 100, 102, 103, 104, 105,
                  280, 281, 282, 283, 284, 285, 286, 287, 288, 291, 303, 306);
    for (size_t i = 0; i < 64; ++i)
        reject(tasks+i);
    for (size_t i = 308; i < 352; ++i)
        reject(tasks+i);
    memcpy(expected+320, packet, sizeof packet);
    expected[320+14] = 0;
    expected[320+18] = stacks[3];
    expected[3] = 0x01000400;
    expected[308] = 0x51554144;
    assert(invoke() == 0 && !calls && packet[14] == 4);
    assert(!memcmp(tasks, expected, sizeof expected));
    request(0x40000547, 56, 0x50f00);
    packet[10] = stacks[3];
    assert(invoke() == 22 && !calls);
    assert(!memcmp(tasks, expected, sizeof expected));
}

static void reject_tick(uint64_t *field, uint64_t prior)
{
    uint64_t before[352], live[20], c[32];
    *field ^= 1;
    memcpy(before, tasks, sizeof before);
    memcpy(live, interrupt, sizeof live);
    memcpy(c, clock_state, sizeof c);
    if (f46(interrupt, clock_state, prior) != 22) {
        fprintf(stderr, "accepted event %p at %lu\n", (void *)field, prior);
        assert(0);
    }
    assert(!memcmp(before, tasks, sizeof before));
    assert(!memcmp(live, interrupt, sizeof live));
    assert(!memcmp(c, clock_state, sizeof c));
    *field ^= 1;
    ++refusals;
}

static void complete(void)
{
    uint64_t before[352], live[20];
    uint64_t prior = clock_state[1];
    clock_state[1]++;
    clock_state[4] = prior+2;
    memcpy(before, tasks, sizeof before);
    memcpy(live, interrupt, sizeof live);
    assert(!f46(interrupt, clock_state, prior));
    assert(!memcmp(before, tasks, sizeof before));
    assert(!memcmp(live, interrupt, sizeof live));
    ++late;
}

static void deliver(unsigned int at, unsigned int span, uint64_t slots[4])
{
    memcpy(interrupt, packet, sizeof interrupt);
    interrupt[7] = 1;
    interrupt[9] = 3;
    interrupt[14] = 0;
    interrupt[15] = 0x40000900;
    interrupt[17] = 0x10297;
    for (unsigned int delta = 1; delta <= at; ++delta) {
        uint64_t prior = 35+delta-1;
        interrupt[7] = 1000*delta;
        clock_state[1] = prior+1;
        clock_state[4] = prior+2;
        const unsigned int fields[] = {
            0, 1, 2, 3, 64, 69, 78, 79, 82, 84, 89, 98, 99, 102,
            104, 105, 106, 107, 108, 109, 110, 111, 280, 281, 282, 283,
            286, 287, 308, 309, 310, 311, 312, 313, 314, 315, 319,
            340, 341, 342, 343, 344, 345, 346, 347, 348, 349, 350, 351,
        };
        for (unsigned int j = 0; j < sizeof fields/sizeof fields[0]; ++j)
            reject_tick(tasks+fields[j], prior);
        reject_tick(interrupt, prior);
        reject_tick(interrupt+15, prior);
        reject_tick(interrupt+18, prior);
        reject_tick(clock_state+1, prior);
        reject_tick(clock_state+4, prior);
        assert(!f46(interrupt, clock_state, prior));
        assert(tasks[106] == ((uint64_t)delta<<58 | tasks[108]<<32 | tasks[345]));
        assert(tasks[110] == prior+1 && tasks[111] == (delta == span ? 2 : 0));
        assert(tasks[98] == (delta == span ? UINT64_MAX-109 : 0));
        assert(interrupt[2] == (delta == span ? 2 : 1));
        if (delta == span)
            slots[1] &= ~UINT64_C(1);
        assert(!memcmp(tasks, slots, 4*sizeof *slots));
        assert(!tasks[78] && tasks[350] == (delta == span ? 1 : 3));
        ++ticks;
    }
    if (at == span) {
        ++expirations;
        complete();
    } else {
        ++wins;
    }
}

static void run(uint64_t ns, unsigned int at, unsigned int span)
{
    int expired = at == span;
    clock_state[1] = 35;
    clock_state[4] = 36;
    memcpy(user+16, &ns, sizeof ns);
    const unsigned int rounds = 3;
    user[0] = 0xfe;
    user[1] = 0xca;
    admission(rounds);
    uint64_t generation[4] = {10, 9, 1, 1};
    uint64_t slots[4] = {0x0a010100, 0x09000200, 0x01000300, 0x01000400};
    uint64_t offsets[4] = {64, 84, 288, 320};
    for (unsigned int step = 0; step <= rounds*4; ++step) {
        unsigned int slot = step%4;
        unsigned int id = slot+1;
        unsigned int iteration = step/4;
        assert(packet[18] == stacks[slot] && packet[2] == 1);
        if (step == 1) {
            assert(packet[0] == 0x102 && packet[15] == 0x40000180);
            packet[3] = rounds;
        }
        if (step == 2 || step == 3) {
            assert(packet[0] == 0x101 && !packet[14] && packet[15] == 0x40000547);
            packet[0] = 0x100+id;
        }
        assert(packet[0] == 0x100+id && packet[3] == rounds && packet[6] == iteration);
        assert(!memcmp(tasks, slots, sizeof slots));
        if (step == 8 || step == 9) {
            assert(packet[9] == 0x600000 && packet[10] == 128);
            assert(packet[11] == 0xcafe && packet[15] == 0x40000647);
            assert(packet[14] == (slot && expired ? UINT64_MAX-109 : 0));
            assert(packet[5] == (slot ? 0x600008 : 0));
            packet[5] = 0;
        }
        request(0x400005c7, 186, 0);
        for (unsigned int j = 0; j < 64; ++j)
            reject(tasks+j);
        REFUSE_FIELDS(tasks, 104, 105, 106, 107, 108, 109, 110, 111, 280, 281,
                      282, 283, 284, 285, 286, 287, 308, 309, 310, 312, 313, 314, 319);
        for (unsigned int k = 340; k < 352; ++k)
            reject(tasks+k);
        REFUSE_FIELDS(packet, 0, 2, 3, 4, 5, 6, 7, 9, 10, 11, 12, 14, 16, 17, 18, 19);
        assert(invoke() == 0 && !calls && packet[14] == id);
        assert(tasks[310] == step+1 && tasks[311] == slots[slot]);
        ++identities;
        if (step == rounds*4)
            break;
        int leaving = slot && iteration+1 == rounds;
        packet[6]++;
        if (step == 6)
            deliver(at, span, slots);
        int sleeping = iteration == 1 && slot < 2;
        if (iteration == 1) {
            request(0x40000647, 202, 0x600000);
            packet[10] = sleeping ? 128 : 129;
            packet[5] = slot == 1 ? 0x600008 : 0;
            packet[11] = sleeping ? 0xcafe : slot == 2 ? 2 : 1;
            if (slot == 1) {
                reject(clock_state+1);
                uint64_t input = (UINT64_C(1)<<62) | 0xcafe;
                assert(native_disk_init_yield(packet, sizeof packet, 202, input) == 22);
                assert(native_disk_init_yield(packet, sizeof packet, 202, input+(UINT64_C(60000001)<<32)) == 22);
                refusals += 2;
            }
            for (unsigned int k = 0; k < 64; ++k)
                reject(tasks+k);
            for (unsigned int k = 340; k < 352; ++k)
                reject(tasks+k);
            REFUSE_FIELDS(tasks, 104, 105, 280, 308, 309, 310, 311, 312, 313);
            REFUSE_FIELDS(packet, 0, 2, 3, 4, 5, 6, 7, 9, 10, 12, 13, 16, 17, 18, 19);
            user[0] ^= 1;
            reject(NULL);
            user[0] ^= 1;
            if (sleeping) {
                packet[11] = UINT64_C(0x100000001);
                reject(packet+11);
                packet[11] = 0xcafe;
                uint64_t before[352], live[20];
                packet[11]++;
                memcpy(before, tasks, sizeof before);
                memcpy(live, packet, sizeof live);
                live[14] = UINT64_MAX-10;
                assert(!invoke() && !memcmp(tasks, before, sizeof before));
                assert(!memcmp(packet, live, sizeof packet));
                ++mismatches;
                packet[14] = 202;
                packet[11]--;
            } else {
                unsigned int wake = slot == 2 ? 2-expired : 0;
                uint64_t observed = clock_state[1];
                clock_state[1] = 34;
                reject(NULL);
                if (slot == 2 && !expired) {
                    clock_state[1] = observed+1;
                    reject(NULL);
                }
                clock_state[1] = observed;
                if (slot == 2) {
                    packet[11] = 1;
                    reject(NULL);
                }
                packet[11] = 1;
                reject(packet+11);
                packet[11] = 0x80000001;
                reject(packet+11);
                packet[11] = slot == 2 ? 2 : 1;
                assert(!invoke() && packet[14] == wake && !calls);
                total += wake;
                empty += !wake;
                if (slot == 2)
                    slots[0] &= ~UINT64_C(1);
                slots[1] &= ~UINT64_C(1);
                assert(!memcmp(tasks, slots, sizeof slots));
                assert(tasks[343] == id && tasks[343+id] == slots[slot]);
                assert(tasks[345+id] == wake);
                assert(!tasks[350] && tasks[111] == (expired ? 2 : 1));
                complete();
                packet[14] = 202;
                reject(NULL);
            }
        }
        if (!sleeping)
            request(leaving ? 0x40000687 : 0x40000647, leaving ? 60 : 24, id);
        unsigned int next = id%4;
        reject(tasks+311);
        reject(tasks+offsets[next]);
        reject(tasks+offsets[next]+18);
        reject(tasks+offsets[next]+15);
        uint64_t expected[20];
        memcpy(expected, packet, sizeof expected);
        if (!leaving)
            expected[14] = 0;
        assert(invoke() == 0 && !calls);
        assert(!memcmp(expected, tasks+offsets[slot], sizeof expected));
        assert(tasks[280] == step+1 && tasks[slot == 3 ? 340 : 281+slot] == slots[slot]);
        slots[slot] -= 65536;
        if (sleeping) {
            slots[slot] |= 1;
            assert(tasks[343] == id && tasks[350] == (slot == 0 ? 1 : 3));
            assert(tasks[343+id] == (slots[slot]-1+65536));
            assert(tasks[351] == 0xcafe);
            if (slot) {
                assert(tasks[106] == (ns<<32 | tasks[345]));
                assert(tasks[107] == 35 && tasks[108] == ns && tasks[109] == 35+span);
                assert(tasks[110] == 35 && !tasks[111]);
            }
            ++waits;
        }
        if (leaving) {
            slots[slot] |= 128;
            assert(tasks[slot == 3 ? 342 : 283+slot] == id);
            ++exits;
        }
        ++generation[next];
        slots[next] = (generation[next] << 24) | 65536 | ((next+1) << 8);
        ++handoffs;
    }
    request(0x40000707, 231, 42);
    REFUSE_FIELDS(process, 0, 1, 2, 3);
    REFUSE_FIELDS(tasks, 0, 1, 2, 3, 280, 284, 285, 310, 311, 340, 342);
    assert(invoke() == 16 && calls == 1 && tasks[312] == slots[0]);
    slots[0] = (slots[0]-65536) | 128;
    assert(!memcmp(tasks, slots, sizeof slots));
    assert(tasks[286] == 42 && tasks[287] == 231);
}

int main(void)
{
    for (unsigned int band = 0; band < 6; ++band) {
        unsigned int nanos[] = {band*10000000+1, (band+1)*10000000-1, (band+1)*10000000};
        for (unsigned int i = 0; i < 3; ++i)
            for (unsigned int at = 0; at <= band+2; ++at)
                run(nanos[i], at, band+2);
    }
    printf("%u wins, %u expirations, %u active, %u late, %u waits, %u mismatches, %u notified, "
           "%u empty, %u handoffs, %u ids, %u exits, %u refusals\n",
           wins, expirations, ticks, late, waits, mismatches, total, empty,
           handoffs, identities, exits, refusals);
}
