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

static void refuse(uint64_t *field, size_t bit, uint32_t code, int64_t result)
{
    uint64_t before[288], record[4], expected[20];
    unsigned char page[4096];
    *field ^= UINT64_C(1) << bit;
    memcpy(before, tasks, sizeof tasks);
    memcpy(record, process, sizeof process);
    memcpy(expected, packet, sizeof packet);
    memcpy(page, user, sizeof page);
    expected[14] = (uint64_t)result;
    assert(invoke() == code && calls == 0);
    assert(!memcmp(before, tasks, sizeof tasks));
    assert(!memcmp(record, process, sizeof process));
    assert(!memcmp(page, user, sizeof page));
    assert(!memcmp(expected, packet, sizeof packet));
    packet[14] = 56;
    *field ^= UINT64_C(1) << bit;
    ++refusals;
}

static void rejected_exit(uint64_t *field)
{
    uint64_t before[288], record[4], expected[20];
    unsigned char page[4096];
    *field ^= 1;
    memcpy(before, tasks, sizeof tasks);
    memcpy(record, process, sizeof process);
    memcpy(expected, packet, sizeof packet);
    memcpy(page, user, sizeof page);
    assert(invoke() == 22 && calls == 0);
    assert(!memcmp(before, tasks, sizeof tasks));
    assert(!memcmp(record, process, sizeof process));
    assert(!memcmp(page, user, sizeof page));
    assert(!memcmp(expected, packet, sizeof packet));
    *field ^= 1;
    ++refusals;
}

#define REFUSE_FIELDS(buf, ...) do { \
    const unsigned int list[] = {__VA_ARGS__}; \
    for (size_t j = 0; j < sizeof list / sizeof list[0]; ++j) \
        rejected_exit(buf + list[j]); \
} while (0)

static void trial(uint64_t status, unsigned char fill)
{
    uint64_t input[20] = {0x101, fill, 0, 0, 0x246, 0x600000, 0, 0, 0, 0x1250f00,
                          0x40007ff0, 0, 0x40000147, 0, 56, 0x40000147, 0x43, 0x246,
                          0x40006ff0, 0x3b};
    uint64_t before[288], parent[20], child[20];
    unsigned char page[4096];
    calls = 0;
    memcpy(packet, input, sizeof input);
    memset(tasks, 0, sizeof tasks);
    memset(process, 0, sizeof process);
    memset(user, fill, sizeof user);
    memset(page, fill, sizeof page);
    if (!fill) {
        const size_t fields[] = {5, 7, 9, 10, 11};
        for (size_t i = 0; i < sizeof fields / sizeof fields[0]; ++i)
            for (size_t bit = 0; bit < 64; ++bit)
                refuse(&packet[fields[i]], bit, 0, -22);
        for (size_t j = 0; j < 288; ++j)
            refuse(&tasks[j], j%64, 0, -11);
        assert(native_disk_init_yield_adapter(packet, sizeof packet, user, 4095,
                                             context, sizeof context) == 22);
        assert(!memcmp(packet, input, sizeof input) && !memcmp(page, user, sizeof page));
        assert(!tasks[0] && !tasks[1] && !tasks[283]);
        ++refusals;
    }
    assert(invoke() == 0 && !calls);
    assert(packet[14] == 2 && tasks[283] == 0x600000);
    memcpy(child, input, sizeof child);
    child[14] = 0;
    child[18] = input[10];
    assert(!memcmp(tasks+84, child, sizeof child));
    memset(page, 0, 4);
    page[0] = 2;
    assert(!memcmp(page, user, sizeof page));

    /* Set only the scheduler state normally reached after the 35th tick. */
    tasks[0] = 0x0a010100;
    tasks[1] = 0x09000200;
    tasks[84] = 0x102;
    tasks[99] = 0x40000180;
    tasks[104] = 16;
    tasks[105] = 2;
    packet[2] = 1;
    packet[5] = 0;
    packet[9] = 0x600000;
    packet[10] = 128;
    packet[11] = 3;
    packet[12] = packet[15] = 0x400001e7;
    packet[14] = 202;
    memcpy(before, tasks, sizeof before);
    assert(invoke() == 0 && packet[14] == UINT64_MAX-10);
    assert(!memcmp(before, tasks, sizeof before) && !memcmp(page, user, sizeof page));
    packet[11] = 2;
    packet[14] = 202;
    user[0] = 3;
    assert(invoke() == 22 && !calls && packet[14] == 202 && user[0] == 3);
    assert(!memcmp(before, tasks, sizeof before));
    ++refusals;
    user[0] = 2;
    memcpy(parent, packet, sizeof parent);
    parent[14] = 0;
    assert(invoke() == 0 && !calls && packet[0] == 0x102 && packet[2] == 1);
    assert(tasks[0] == 0x0a000101 && tasks[1] == 0x0a010200);
    assert(!memcmp(page, user, sizeof page));
    assert(!memcmp(parent, tasks+64, sizeof parent));
    packet[9] = status;
    packet[12] = packet[15] = 0x4000024c;
    packet[14] = 60;
    packet[17] = 0x246;
    memcpy(child, packet, sizeof child);
    REFUSE_FIELDS(packet, 0, 2, 4, 12, 14, 15, 16, 17, 18, 19);
    REFUSE_FIELDS(process, 0, 1, 2, 3);
    REFUSE_FIELDS(tasks, 0, 1, 64, 66, 69, 73, 74, 75, 78, 79, 80, 81, 82, 83,
                  104, 105, 106, 107, 108, 109, 110, 111, 280, 281, 282, 283, 284,
                  285, 286, 287);
    assert(invoke() == 0 && !calls && !memcmp(parent, packet, sizeof parent));
    page[0] = 0;
    assert(!memcmp(page, user, sizeof page));
    assert(tasks[0] == 0x0b010100 && tasks[1] == 0x0a000280);
    assert(tasks[109] == 0x0a010200 && tasks[280] == 2 && tasks[282] == 0x0a010200);
    assert(!tasks[283] && tasks[284] == (status & 255));
    memcpy(packet, child, sizeof child);
    memcpy(before, tasks, sizeof before);
    user[0] = 7;
    assert(invoke() == 22 && !calls && !memcmp(packet, child, sizeof child));
    assert(user[0] == 7 && !memcmp(tasks, before, sizeof before));
    ++refusals;
    memcpy(packet, parent, sizeof parent);
    packet[14] = 186;
    packet[15] = 0x40000287;
    assert(invoke() == 0 && !calls && packet[14] == 1);
    packet[9] = 42;
    packet[14] = 231;
    packet[15] = 0x400002a4;
    assert(invoke() == 16 && calls == 1);
    assert(tasks[0] == 0x0b000180 && tasks[1] == 0x0a000280);
    assert(tasks[283] == 0x0b010100 && tasks[287] == 231 && user[0] == 7);
}

int main(void)
{
    for (size_t i = 0; i < 256; ++i)
        trial(UINT64_MAX-i, (unsigned char)i);
    printf("256 joins, 256 mismatches, %u refusals\n", refusals);
}
