/* SPDX-License-Identifier: GPL-2.0-only */
/* Check all wake positions against a repeated subtraction timeout model. */
#include <assert.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

#define WORDS(name, n) \
    static uint64_t name[n] __attribute__((section("." #name), aligned(8)))
WORDS(process, 4);
WORDS(packet, 20);
WORDS(tasks, 288);
WORDS(clock_state, 32);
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
    if (f[14] == 231) {
        process[0] = 1;
        process[1] = f[9];
        process[2] = 231;
        return 16;
    }
    assert(f[14] == 24);
    f[14] = 0;
    return 0;
}

static uint32_t invoke(void)
{
    return native_disk_init_yield_adapter(
        packet, sizeof packet, user, sizeof user, context, sizeof context);
}

WORDS(interrupt, 20);
extern uint64_t f46(uint64_t *, uint64_t *, uint64_t);
static unsigned int expired, signalled, refused;

static void seed_timed(uint64_t ns, uint64_t start)
{
    memset(user, 0, sizeof user);
    memset(packet, 0, sizeof packet);
    memset(tasks, 0, sizeof tasks);
    memset(process, 0, sizeof process);
    calls = 0;
    uint32_t initial = 0x81234567;
    memcpy(user, &initial, sizeof initial);
    memcpy(user+16, &ns, sizeof ns);
    clock_state[1] = start;
    packet[0] = 0x101;
    packet[2] = 1;
    packet[5] = 0x600008;
    packet[9] = 0x600000;
    packet[10] = 128;
    packet[11] = initial;
    packet[14] = 202;
    packet[15] = 0x400001e7;
    packet[16] = 0x43;
    packet[17] = 0x246;
    packet[18] = 0x40006ff0;
    packet[19] = 0x3b;
    tasks[0] = 0x0a010100;
    tasks[1] = 0x09000200;
    tasks[84] = 0x102;
    tasks[99] = 0x40000180;
    tasks[100] = 0x43;
    tasks[101] = 0x10246;
    tasks[102] = 0x40007ff0;
    tasks[103] = 0x3b;
    tasks[104] = 16;
    tasks[105] = 2;
}

static void reject_entry(void)
{
    uint64_t old[288], frame[20];
    memcpy(old, tasks, sizeof old);
    memcpy(frame, packet, sizeof frame);
    assert(invoke() == 22 && !calls);
    assert(!memcmp(old, tasks, sizeof old) && !memcmp(frame, packet, sizeof frame));
    ++refused;
}

static void check_tick(uint64_t tick, int reject)
{
    uint64_t old[288], frame[20];
    memcpy(old, tasks, sizeof old);
    memcpy(frame, interrupt, sizeof frame);
    clock_state[1] = tick+1;
    assert(f46(interrupt, clock_state, tick) == (reject ? 22 : 0));
    assert(!memcmp(old, tasks, sizeof old) && !memcmp(frame, interrupt, sizeof frame));
    refused += reject;
}

static void trial(uint64_t ns, uint64_t start, unsigned int wait)
{
    unsigned int span = 1;
    for (int64_t left = (int64_t)ns; left > 0; left -= 10000000)
        ++span;
    seed_timed(ns, start);
    packet[11] ^= 1;
    assert(invoke() == 0 && packet[14] == UINT64_MAX-10 && !calls);
    assert(tasks[0] == 0x0a010100 && !tasks[106] && !tasks[107] && !tasks[286] && !tasks[287]);
    packet[11] ^= 1;
    packet[14] = 202;
    assert(invoke() == 0 && !calls && packet[0] == 0x102);
    assert(tasks[107] == start && tasks[111] == start);
    assert(tasks[108] == 0x0a010100 && !tasks[109]);
    assert(tasks[286] == ns && tasks[287] == start+span);
    assert(tasks[0] == 0x0a000101 && tasks[1] == 0x0a010200);
    memcpy(interrupt, packet, sizeof interrupt);
    interrupt[2] = 0;
    const int fields[] = {0, 1, 64, 66, 67, 69, 73, 74, 75, 78, 79, 80, 81, 82, 83,
                          106, 107, 108, 109, 110, 111, 280, 281, 282, 287};
    for (size_t j = 0; j < sizeof fields / sizeof fields[0]; ++j) {
        tasks[fields[j]] ^= 1;
        check_tick(start, 1);
        tasks[fields[j]] ^= 1;
    }
    tasks[286] ^= 1u << 28;
    check_tick(start, 1);
    tasks[286] ^= 1u << 28;
    check_tick(start+1, 1);
    clock_state[1] = start;
    for (unsigned int i = 0; i < wait; ++i) {
        clock_state[1] = start+i+1;
        assert(f46(interrupt, clock_state, start+i) == 0);
        assert(tasks[111] == start+i+1);
        if (i+1 < span)
            assert(!tasks[109] && tasks[0] == 0x0a000101 && interrupt[0] == 0x102);
    }
    if (wait == span) {
        assert(interrupt[0] == 0x101 && interrupt[5] == 0x600008);
        assert(interrupt[14] == UINT64_MAX-109 && tasks[109] == UINT64_MAX-109);
        assert(tasks[0] == 0x0b010100 && tasks[1] == 0x0a000200);
        check_tick(start+span, 0);
        packet[9] = 0x600000;
        packet[10] = 129;
        packet[11] = 1;
        packet[14] = 202;
        packet[15] = 0x40000249;
        packet[17] = 0x246;
        reject_entry();
        ++expired;
    } else {
        packet[9] = 0x600000;
        packet[10] = 129;
        packet[11] = 1;
        packet[14] = 202;
        packet[15] = 0x40000249;
        packet[17] = 0x246;
        assert(invoke() == 0 && packet[14] == 1 && !calls);
        assert(tasks[109] == 0x0a010200 && tasks[0] == 0x0a000100);
        for (unsigned int i = wait; i <= span; ++i)
            check_tick(start+i, 0);
        packet[14] = 202;
        packet[15] = 0x40000287;
        assert(invoke() == 0 && !packet[14] && !calls);
        packet[14] = 24;
        packet[15] = 0x400001e7;
        assert(invoke() == 0 && calls == 1);
        assert(packet[0] == 0x101 && !packet[14] && packet[5] == 0x600008);
        assert(tasks[0] == 0x0b010100 && tasks[1] == 0x0a000200);
        ++signalled;
    }
}

int main(void)
{
    assert((uintptr_t)packet == 0x480f60 && (uintptr_t)tasks == 0x4d1700);
    assert((uintptr_t)process == 0x4145b0 && (uintptr_t)clock_state == 0x4c1500);
    assert((uintptr_t)interrupt == 0x4c0f60);
    for (unsigned int n = 1; n <= 6; ++n)
        for (unsigned int w = 0; w <= n+1; ++w) {
            trial(10000000u*(n-1)+1, 35, w);
            trial(10000000u*n-1, 35, w);
            trial(10000000u*n, 35, w);
        }
    trial(60000000, UINT64_MAX-8, 7);
    seed_timed(60000000, UINT64_MAX-7);
    reject_entry();
    seed_timed(1, 0);
    reject_entry();
    seed_timed(0, 35);
    reject_entry();
    seed_timed(60000001, 35);
    reject_entry();
    seed_timed(UINT64_MAX, 35);
    reject_entry();
    seed_timed(1, 35);
    for (int bit = 0; bit < 8; ++bit) {
        user[8+bit] = 1;
        reject_entry();
        user[8+bit] = 0;
    }
    printf("%u active winners, %u timeouts, %u timed refusals\n", signalled, expired, refused);
}
