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
WORDS(interrupt, 20);
WORDS(clock_state, 12);
extern uint64_t f46(uint64_t *, uint64_t *, uint64_t);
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


static unsigned int ticks;

static void tick(void)
{
    uint64_t before[288];
    memcpy(before, tasks, sizeof before);
    memcpy(interrupt, packet, sizeof packet);
    clock_state[1] = 36+ticks;
    assert(f46(interrupt, clock_state, 35+ticks) == 0);
    assert(!memcmp(before, tasks, sizeof before) && !memcmp(packet, interrupt, sizeof packet));
    ++ticks;
}

static void reject(uint64_t *field)
{
    uint64_t before[288], expected[20];
    unsigned char page[4096];
    *field ^= 1;
    memcpy(before, tasks, sizeof before);
    memcpy(expected, packet, sizeof packet);
    memcpy(page, user, sizeof page);
    assert(invoke() == 22 && !calls);
    assert(!memcmp(before, tasks, sizeof before));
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

static void validate_slots(void)
{
    for (unsigned int i = 0; i < 64; ++i)
        reject(tasks+i);
    REFUSE_FIELDS(tasks, 104, 105, 106, 107, 108, 109, 110, 111,
                  280, 281, 282, 283, 284, 285, 286, 287);
    REFUSE_FIELDS(packet, 0, 2, 3, 4, 12, 14, 16, 17, 18, 19);
}

static void control(uint64_t id, uint64_t call, uint64_t ip)
{
    packet[3] = id;
    packet[4] = packet[17] = 0x246;
    packet[12] = packet[15] = ip;
    packet[14] = call;
}

static uint64_t parent_ticket(uint64_t id)
{
    return ((id+8) << 24) | 0x10100;
}

static uint64_t child_ticket(uint64_t id)
{
    return 0x02010000 | (id << 8);
}

static void prepare(uint64_t id)
{
    control(id, 56, 0x40000347);
    packet[5] = 0x600000;
    packet[9] = 0x1250f00;
    packet[10] = 0x40007ff0;
    packet[11] = 0;
}

static void initial(void)
{
    memset(process, 0, sizeof process);
    memset(tasks, 0, sizeof tasks);
    memset(packet, 0, sizeof packet);
    memset(user, 0x85, sizeof user);
    memset(user, 0, 4);
    packet[0] = 0x101;
    packet[1] = 739;
    packet[2] = 1;
    packet[16] = 0x43;
    packet[18] = 0x40006ff0;
    packet[19] = 0x3b;
    tasks[0] = 0x0b010100;
    tasks[1] = 0x0a000280;
    tasks[104] = 16;
    tasks[105] = 2;
    tasks[106] = 0x600000;
    tasks[108] = tasks[281] = tasks[285] = 0x0a010100;
    tasks[109] = tasks[282] = tasks[286] = 0x0a010200;
    tasks[110] = 2;
    tasks[280] = 2;
    tasks[284] = 17;
    tasks[287] = 1;
}

static void cycle(uint64_t id)
{
    uint64_t parent[20], child[20], retired[20];
    prepare(id);
    validate_slots();
    REFUSE_FIELDS(packet, 5, 7, 9, 10, 11);
    memcpy(child, packet, sizeof child);
    child[14] = 0;
    child[18] = 0x40007ff0;
    assert(invoke() == 0 && !calls && packet[14] == id);
    assert(tasks[id-1] == (0x01000000 | (id << 8)));
    assert(tasks[283] == 0x600000);
    assert(!memcmp(user, &id, 4) && !memcmp(tasks+84, child, sizeof child));
    tick();
    control(id, 202, 0x400003c7);
    packet[5] = 0;
    packet[9] = 0x600000;
    packet[10] = 0;
    packet[11] = id;
    memcpy(parent, packet, sizeof parent);
    parent[14] = 0;
    validate_slots();
    REFUSE_FIELDS(packet, 5, 9, 10, 11);
    REFUSE_FIELDS(tasks, 84, 86, 87, 88, 89, 91, 93, 94, 95, 96, 98, 99, 100, 101, 102, 103);
    user[0] ^= 1;
    assert(invoke() == 22 && !calls && user[0] == (id ^ 1));
    user[0] ^= 1;
    ++refusals;
    assert(invoke() == 0 && !calls && !memcmp(packet, child, sizeof child));
    assert(!memcmp(tasks+64, parent, sizeof parent));
    assert(tasks[0] == parent_ticket(id)-65535 && tasks[id-1] == child_ticket(id));
    assert(tasks[280] == 2*id-3 && tasks[110] == id && tasks[109] == 0);
    tick();
    control(id, 186, 0x40000447);
    packet[0] = 0x100+id;
    validate_slots();
    assert(invoke() == 0 && packet[14] == id);
    tick();
    control(id, 60, 0x40000487);
    packet[9] = id;
    validate_slots();
    REFUSE_FIELDS(packet, 9);
    REFUSE_FIELDS(tasks, 64, 66, 67, 68, 69, 71, 73, 74, 75, 76, 78, 79, 80, 81, 82, 83);
    memcpy(retired, packet, sizeof retired);
    assert(invoke() == 0 && !calls && !memcmp(packet, parent, sizeof parent));
    assert(tasks[0] == parent_ticket(id+1));
    assert(tasks[id-1] == (0x02000080 | (id << 8)));
    assert(tasks[280] == 2*id-2 && tasks[109] == child_ticket(id));
    assert(!tasks[283] && tasks[284] == id && tasks[285] == parent_ticket(id));
    assert(tasks[286] == child_ticket(id) && tasks[287] == 1);
    assert(!memcmp(user, "\0\0\0\0", 4));
    for (unsigned int j = 4; j < sizeof user; ++j)
        assert(user[j] == 0x85);
    tick();

    /* An old child exit must leave the newly available user word alone. */
    memcpy(packet, retired, sizeof retired);
    user[0] = 0x91;
    uint64_t before[288];
    memcpy(before, tasks, sizeof before);
    assert(invoke() == 22 && !calls && user[0] == 0x91);
    assert(!memcmp(tasks, before, sizeof before));
    ++refusals;
    user[0] = 0;
    memcpy(packet, parent, sizeof parent);
}

int main(void)
{
    initial();
    for (uint64_t id = 3; id <= 64; ++id)
        cycle(id);
    prepare(65);
    uint64_t before[288];
    memcpy(before, tasks, sizeof before);
    for (unsigned int j = 0; j < 4; ++j) {
        packet[14] = 56;
        assert(invoke() == 0 && packet[14] == UINT64_MAX-10);
        assert(!memcmp(tasks, before, sizeof before) && !user[0] && !calls);
    }
    control(65, 186, 0x400004c7);
    assert(invoke() == 0 && !calls && packet[14] == 1);
    control(65, 231, 0x40000507);
    packet[9] = 42;
    assert(invoke() == 16 && calls == 1);
    assert(tasks[0] == 0x49000180 && tasks[1] == 0x0a000280);
    for (uint64_t id = 3; id <= 64; ++id)
        assert(tasks[id-1] == (0x02000080 | (id << 8)));
    assert(tasks[283] == parent_ticket(65) && tasks[287] == 231);
    printf("62 successors, 4 exhausted, %u ticks, %u refusals\n", ticks, refusals);
}
