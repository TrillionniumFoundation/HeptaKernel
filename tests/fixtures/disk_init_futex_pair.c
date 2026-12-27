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

static unsigned int refusals;

static void trial_refusal(uint64_t *field)
{
    uint64_t old_packet[20], old_tasks[288];
    *field ^= 1;
    memcpy(old_packet, packet, sizeof packet);
    memcpy(old_tasks, tasks, sizeof tasks);
    assert(invoke() == 22);
    assert(!memcmp(old_packet, packet, sizeof packet));
    assert(!memcmp(old_tasks, tasks, sizeof tasks));
    assert(calls == 0);
    *field ^= 1;
    ++refusals;
}

#define REFUSE_FIELDS(buf, ...) do { \
    const unsigned int list[] = {__VA_ARGS__}; \
    for (size_t j = 0; j < sizeof list / sizeof list[0]; ++j) \
        trial_refusal(buf + list[j]); \
} while (0)

static void run_pair(uint32_t val, uint32_t count)
{
    memset(process, 0, sizeof process);
    memset(packet, 0, sizeof packet);
    memset(tasks, 0, sizeof tasks);
    calls = 0;
    packet[0] = 0x101;
    packet[2] = 1;
    packet[9] = 0x600000;
    packet[10] = 128;
    packet[11] = val ^ 1;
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
    tasks[102] = 0x40007ff0;
    tasks[103] = 0x3b;
    tasks[104] = 16;
    tasks[105] = 2;
    memcpy(user, &val, sizeof val);
    uint64_t before[288];
    memcpy(before, tasks, sizeof tasks);
    assert(invoke() == 0 && packet[14] == UINT64_MAX-10);
    assert(!memcmp(tasks, before, sizeof tasks));
    packet[14] = 202;
    packet[11] = (UINT64_C(42) << 32) | val;
    REFUSE_FIELDS(packet, 0, 2, 5, 9, 10, 15, 16, 17, 18, 19);
    REFUSE_FIELDS(tasks, 0, 1, 84, 86, 99, 100, 102, 103, 104, 105, 106, 107,
                  108, 109, 110, 111, 280, 281, 282, 285);
    assert(invoke() == 0 && packet[0] == 0x102 && packet[2] == 1);
    assert(tasks[0] == 0x0a000101 && tasks[1] == 0x0a010200);
    assert(tasks[106] == 0x600000 && tasks[108] == 0x0a010100);
    assert(tasks[109] == 0 && tasks[110] == val && tasks[280] == 1);
    assert(tasks[281] == tasks[108] && tasks[78] == 0);
    uint32_t changed = ~val;
    memcpy(user, &changed, sizeof changed);
    packet[9] = 0x600004;
    packet[10] = 129;
    packet[11] = count;
    packet[14] = 202;
    packet[15] = 0x40000249;
    packet[17] = 0x246;
    memcpy(before, tasks, sizeof tasks);
    assert(invoke() == 0 && packet[14] == 0);
    assert(!memcmp(tasks, before, sizeof tasks));
    packet[9] = 0x600000;
    packet[14] = 202;
    REFUSE_FIELDS(packet, 0, 2, 9, 10, 15, 16, 17, 18, 19);
    REFUSE_FIELDS(tasks, 0, 1, 64, 66, 73, 74, 75, 78, 79, 80, 81, 82, 83,
                  104, 105, 106, 107, 108, 109, 110, 280, 281, 282, 285);
    assert(invoke() == 0 && packet[14] == 1);
    assert(tasks[0] == 0x0a000100 && tasks[1] == 0x0a010200);
    assert(tasks[109] == 0x0a010200 && tasks[280] == 1);
    packet[14] = 202;
    packet[15] = 0x40000287;
    memcpy(before, tasks, sizeof tasks);
    assert(invoke() == 0 && packet[14] == 0 && calls == 0);
    assert(!memcmp(tasks, before, sizeof tasks));
    packet[14] = 24;
    packet[15] = 0x400001e7;
    assert(invoke() == 0 && calls == 1);
    assert(packet[0] == 0x101 && packet[11] == ((UINT64_C(42) << 32) | val));
    assert(packet[14] == 0 && packet[15] == 0x400001e7);
    assert(tasks[0] == 0x0b010100 && tasks[1] == 0x0a000200 && tasks[280] == 2);
    packet[14] = 231;
    packet[15] = 0x4000020c;
    packet[9] = 42;
    assert(invoke() == 16 && calls == 2);
    assert(tasks[0] == 0x0b000180 && tasks[1] == 0x0b000280);
    assert(!memcmp(user, &changed, sizeof changed));
}

int main(void)
{
    assert((uintptr_t)packet == 0x480f60 && (uintptr_t)tasks == 0x4d1700);
    assert((uintptr_t)process == 0x4145b0);
    assert((uintptr_t)clock_state == 0x4c1500);
    clock_state[1] = 35;
    for (unsigned int i = 0; i < 32; ++i)
        run_pair(UINT32_C(1) << i, i+1);
    run_pair(0, INT32_MAX);
    run_pair(UINT32_MAX, 1);
    printf("34 matches, 34 unequal, 34 other keys, 34 repeats, %u refusals\n", refusals);
}
