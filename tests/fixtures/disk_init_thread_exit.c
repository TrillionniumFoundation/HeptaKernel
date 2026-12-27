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
    assert(f[14] == 39);
    f[14] = 1;
    return 0;
}

static uint32_t invoke(void)
{
    return native_disk_init_yield_adapter(
        packet, sizeof packet, user, sizeof user, context, sizeof context);
}

static void seed(void)
{
    calls = 0;
    memset(process, 0, sizeof process);
    memset(packet, 0, sizeof packet);
    memset(tasks, 0, sizeof tasks);
    packet[0] = 0x102;
    packet[2] = 1;
    packet[9] = 17;
    packet[14] = 60;
    packet[15] = 0x4000026c;
    packet[18] = 0x40007ff0;
    tasks[0] = 0x0a000100;
    tasks[1] = 0x0a010200;
    tasks[104] = 16;
    tasks[105] = 2;
    tasks[280] = 1;
    tasks[281] = tasks[285] = 0x0a010100;
    tasks[286] = 0x0a010200;
    uint64_t *saved = tasks + 64;
    saved[0] = 0x101;
    saved[2] = 1;
    saved[15] = 0x400001e7;
    saved[16] = 0x43;
    saved[17] = 0x246;
    saved[18] = 0x40006ff0;
    saved[19] = 0x3b;
}

static void refuse(void)
{
    uint64_t old_packet[20], old_tasks[288], old_process[4];
    int before = calls;
    memcpy(old_packet, packet, sizeof packet);
    memcpy(old_tasks, tasks, sizeof tasks);
    memcpy(old_process, process, sizeof process);
    assert(invoke() == 22 && before == calls);
    assert(!memcmp(old_packet, packet, sizeof packet));
    assert(!memcmp(old_tasks, tasks, sizeof tasks));
    assert(!memcmp(old_process, process, sizeof process));
}

int main(void)
{
    assert((uintptr_t)process == 0x4145b0 && (uintptr_t)packet == 0x480f60);
    assert((uintptr_t)tasks == 0x4d1700);
    const int positions[] = {
        0, 1, 64, 66, 78, 79, 80, 81, 82, 83, 104, 105, 280, 281, 285, 286
    };
    const int fields[] = {0, 2, 15, 18};
    for (size_t j = 0; j < sizeof positions / sizeof positions[0]; ++j) {
        seed();
        tasks[positions[j]] ^= 1;
        refuse();
    }
    for (size_t j = 0; j < sizeof fields / sizeof fields[0]; ++j) {
        seed();
        packet[fields[j]] ^= 1;
        refuse();
    }
    for (int j = 0; j < 4; ++j) {
        seed();
        process[j] = 1;
        refuse();
    }
    seed();
    tasks[285] = 0;
    refuse();
    seed();
    tasks[1] -= 1 << 24;
    refuse();
    seed();
    assert(native_disk_init_yield(packet, 159, 60, UINT64_C(1) << 32) == 22);
    assert(native_disk_init_yield(packet+1, 160, 60, UINT64_C(1) << 32) == 22);
    const uint64_t codes[] = {0, 17, 255, 256, 0x234, UINT64_MAX};
    for (size_t j = 0; j < sizeof codes / sizeof codes[0]; ++j) {
        seed();
        packet[9] = codes[j];
        packet[15] = 0x40000227;
        packet[14] = 186;
        tasks[286] = 0;
        assert(invoke() == 0 && calls == 0 && packet[14] == 2);
        packet[15] = 0x4000026c;
        packet[14] = 60;
        assert(invoke() == 0 && calls == 0);
        assert(tasks[0] == 0x0b010100 && tasks[1] == 0x0a000280);
        assert(tasks[282] == 0x0a010200 && tasks[284] == (codes[j] & 255));
        assert(process[0] == 0 && !memcmp(packet, tasks+64, sizeof packet));
        packet[14] = 60;
        refuse();
        packet[14] = 39;
        assert(invoke() == 0 && calls == 1 && packet[14] == 1);
        packet[14] = 186;
        packet[15] = 0x40000287;
        assert(invoke() == 0 && calls == 1 && packet[14] == 1);
        packet[15] = 0x400002a4;
        packet[14] = 231;
        packet[9] = 42;
        assert(invoke() == 16 && calls == 2);
        assert(tasks[0] == 0x0b000180 && tasks[1] == 0x0a000280);
        assert(tasks[283] == 0x0b010100 && tasks[287] == 231);
        packet[14] = 186;
        packet[15] = 0x40000287;
        refuse();
    }
    puts("6 lifetimes, 26 mutated inputs, 2 bounds, 12 stale requests");
}
