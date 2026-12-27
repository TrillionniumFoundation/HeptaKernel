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

static void prepare(uint64_t salt)
{
    memset(packet, 0, sizeof packet);
    memset(tasks, 0, sizeof tasks);
    packet[0] = 0x101;
    packet[1] = salt;
    packet[3] = salt << 17;
    packet[4] = 0x246;
    packet[6] = ~salt;
    packet[8] = salt >> 11;
    packet[9] = 0x50f00;
    packet[10] = 0x40007ff0;
    packet[12] = 0x40000147;
    packet[13] = UINT64_C(0x7654321000000000) | salt;
    packet[14] = 56;
    packet[15] = 0x40000147;
    packet[16] = 0x43;
    packet[17] = 0x246;
    packet[18] = 0x40006ff0;
    packet[19] = 0x3b;
}

static void reject(uint32_t code, int64_t result)
{
    uint64_t old[288], expected[20];
    memcpy(old, tasks, sizeof old);
    memcpy(expected, packet, sizeof expected);
    expected[14] = (uint64_t)result;
    assert(invoke() == code && calls == 0);
    assert(!memcmp(old, tasks, sizeof old) && !memcmp(packet, expected, sizeof expected));
}

static void pair(uint64_t salt)
{
    prepare(salt);
    uint64_t expected[288] = {0}, parent[20];
    memcpy(parent, packet, sizeof parent);
    memcpy(expected+84, packet, sizeof packet);
    parent[14] = 2;
    expected[0] = 0x02010100;
    expected[1] = 0x01000200;
    expected[84+14] = 0;
    expected[84+18] = packet[10];
    expected[105] = 1;
    assert(invoke() == 0 && !calls);
    assert(!memcmp(parent, packet, sizeof parent));
    assert(!memcmp(expected, tasks, sizeof expected));
    packet[14] = 56;
    reject(0, -11);
}

int main(void)
{
    assert((uintptr_t)packet == 0x480f60 && (uintptr_t)tasks == 0x4d1700);
    for (size_t i = 0; i < 64; ++i)
        pair(UINT64_C(1) << i);
    const unsigned int control[] = {0, 2, 4, 12, 15, 16, 17, 18, 19};
    for (size_t i = 0; i < sizeof control / sizeof control[0]; ++i) {
        prepare(i);
        packet[control[i]] ^= 1;
        reject(22, 56);
    }
    const unsigned int arguments[] = {5, 7, 9, 10, 11};
    for (size_t i = 0; i < sizeof arguments / sizeof arguments[0]; ++i)
        for (size_t bit = 0; bit < 64; ++bit) {
            prepare(bit);
            packet[arguments[i]] ^= UINT64_C(1) << bit;
            reject(0, -22);
        }
    for (size_t i = 0; i < 288; ++i) {
        prepare(i);
        tasks[i] = UINT64_C(1) << (i%64);
        reject(0, -11);
    }
    prepare(0);
    packet[10] = packet[18];
    reject(0, -22);
    prepare(9);
    assert(native_disk_init_yield(packet, 159, 56, UINT64_C(1) << 32) == 22);
    assert(native_disk_init_yield(packet+1, 160, 56, UINT64_C(1) << 32) == 22);
    assert(!calls && !tasks[0] && !tasks[1] && packet[14] == 56);
    puts("64 pairs, 64 duplicates, 288 occupied words, 321 arguments, 11 frame refusals");
}
