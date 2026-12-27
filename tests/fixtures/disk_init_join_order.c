/* SPDX-License-Identifier: GPL-2.0-only */
/* Independent host trial of the HIA routing, ready set and frame decisions. */
#include <assert.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

#define WORDS(name, n) \
    static uint64_t name[n] __attribute__((section("." #name), aligned(8)))
static uint64_t process[4] __attribute__((section(".process"), aligned(8), used));
/* The existing sched_yield path also reads the PIT count through f38. */
static uint64_t clock_state[12] __attribute__((section(".clock_state"), aligned(8), used));
WORDS(packet, 20);
WORDS(tasks, 288);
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
    return 22;
}

static uint32_t invoke(void)
{
    return native_disk_init_yield_adapter(
        packet, sizeof packet, user, sizeof user, context, sizeof context);
}

extern uint64_t f46(uint64_t *, uint64_t *, uint64_t);
WORDS(interrupt, 20);
static unsigned int refusals;

static void tick(uint64_t now)
{
    uint64_t before[288], copy[20];
    memcpy(interrupt, packet, sizeof interrupt);
    memcpy(copy, packet, sizeof copy);
    memcpy(before, tasks, sizeof before);
    clock_state[1] = now+1;
    assert(f46(interrupt, clock_state, now) == 0);
    assert(!memcmp(interrupt, copy, sizeof copy));
    assert(!memcmp(tasks, before, sizeof before));
}


static void reject(uint64_t *field)
{
    uint64_t before[288], expected[20];
    unsigned char page[4096];
    *field ^= 1;
    memcpy(before, tasks, sizeof tasks);
    memcpy(expected, packet, sizeof packet);
    memcpy(page, user, sizeof page);
    assert(invoke() == 22 && calls == 0);
    assert(!memcmp(before, tasks, sizeof tasks));
    assert(!memcmp(page, user, sizeof page));
    assert(!memcmp(expected, packet, sizeof packet));
    *field ^= 1;
    ++refusals;
}

#define REFUSE_FIELDS(buf, ...) do { \
    const unsigned int list[] = {__VA_ARGS__}; \
    for (size_t j = 0; j < sizeof list / sizeof list[0]; ++j) \
        reject(buf + list[j]); \
} while (0)

static void trial(unsigned int early, uint64_t code)
{
    uint64_t leader[20] = {0x101, code, 1, 0, 0x246, 0, 0, 0, 0, 0x600000, 0, 2,
                           0x400001e7, 0, 0, 0x400001e7, 0x43, 0x246, 0x40006ff0, 0x3b};
    uint64_t before[288], worker[20];
    memcpy(packet, leader, sizeof packet);
    memset(tasks, 0, sizeof tasks);
    memset(process, 0, sizeof process);
    memset(user, 0, sizeof user);
    user[0] = 2;
    user[4] = 0xa5;
    clock_state[1] = 35;
    tasks[0] = 0x0a010100;
    tasks[1] = 0x09000200;
    tasks[84] = 0x102;
    tasks[99] = 0x40000180;
    tasks[100] = 0x43;
    tasks[102] = 0x40007ff0;
    tasks[103] = 0x3b;
    tasks[104] = 16;
    tasks[105] = 2;
    tasks[283] = 0x600000;
    packet[14] = early ? 24 : 202;
    REFUSE_FIELDS(packet, 0, 2, 4, 5, 9, 10, 11, 12, 15, 16, 17, 18, 19);
    REFUSE_FIELDS(tasks, 0, 1, 84, 86, 99, 100, 102, 103, 104, 105, 106, 107,
                  108, 109, 110, 111, 280, 281, 282, 284, 285, 286, 287);
    assert(invoke() == 0 && !calls);
    assert(packet[0] == 0x102 && packet[2] == 1 && tasks[1] == 0x0a010200);
    assert(tasks[0] == (early ? 0x0a000100 : 0x0a000101));
    assert(tasks[106] == (early ? 0 : 0x600000) && !tasks[111] && tasks[287] == !early);
    assert(!memcmp(tasks+64, leader, sizeof leader));
    assert(user[0] == 2 && user[4] == 0xa5);
    tick(35);
    packet[4] = packet[17] = 0x246;
    packet[9] = code;
    packet[12] = packet[15] = 0x4000024c;
    packet[14] = 60;
    REFUSE_FIELDS(tasks, 0, 1, 64, 66, 69, 73, 74, 75, 78, 79, 80, 81, 82, 83,
                  104, 105, 106, 107, 108, 109, 110, 111, 280, 281, 282, 283, 284,
                  285, 286, 287);
    tasks[74] = 128;
    memcpy(before, tasks, sizeof before);
    assert(invoke() == 22 && !memcmp(before, tasks, sizeof before));
    assert(user[0] == 2 && !calls);
    ++refusals;
    tasks[74] = 0;
    memcpy(worker, packet, sizeof worker);
    assert(invoke() == 0 && !calls && !memcmp(packet, leader, sizeof leader));
    tick(36);
    assert(clock_state[1] == 37);
    assert(tasks[109] == (early ? 0 : 0x0a010200));
    assert(tasks[0] == 0x0b010100 && tasks[1] == 0x0a000280);
    assert(tasks[284] == (code & 255) && !tasks[283]);
    assert(!process[0] && !process[1] && !process[2] && !process[3]);
    assert(user[0] == 0 && user[4] == 0xa5);
    memcpy(before, tasks, sizeof before);
    memcpy(packet, worker, sizeof worker);
    assert(invoke() == 22 && !calls && !memcmp(tasks, before, sizeof before));
    ++refusals;
    if (!early)
        return;
    memcpy(packet, leader, sizeof leader);
    packet[12] = packet[15] = 0x40000307;
    packet[14] = 202;
    REFUSE_FIELDS(packet, 0, 2, 4, 5, 9, 10, 11, 12, 14, 16, 17, 18, 19);
    REFUSE_FIELDS(tasks, 0, 1, 104, 105, 106, 108, 109, 280, 281, 282, 283,
                  285, 286, 287);
    user[0] = 2;
    assert(invoke() == 22 && !calls && user[0] == 2);
    ++refusals;
    user[0] = 0;
    for (unsigned int i = 0; i < 64; ++i) {
        packet[14] = 202;
        assert(invoke() == 0 && packet[14] == UINT64_MAX-10);
        assert(!calls && !memcmp(before, tasks, sizeof before));
        assert(!user[0] && user[4] == 0xa5);
    }
}

int main(void)
{
    for (unsigned int i = 0; i < 64; ++i) {
        trial(0, UINT64_C(1) << i);
        trial(1, ~(UINT64_C(1) << i));
    }
    printf("64 parked, 64 early, 4096 late comparisons, %u refusals\n", refusals);
}
