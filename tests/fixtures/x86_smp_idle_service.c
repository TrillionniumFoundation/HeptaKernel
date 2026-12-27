/* SPDX-License-Identifier: GPL-2.0-only */
/* Test the HIA service decision on local records without sending interrupts. */
#include <assert.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static uint64_t history[2][256] __attribute__((section(".history")));
static uint64_t workers[2][8192] __attribute__((section(".workers")));
extern uint64_t f25(uint64_t *, uint64_t, uint64_t, uint64_t *);
static unsigned int events, published, refused;

static void reject(uint64_t *table, int cpu, uint64_t ticket, uint64_t *worker)
{
    uint64_t before[256], old[8192];
    memcpy(before, table, sizeof before);
    memcpy(old, worker, sizeof old);
    assert(f25(table, cpu, ticket, worker) == 0);
    assert(!memcmp(before, table, sizeof before));
    assert(!memcmp(old, worker, sizeof old));
    ++refused;
}

static void model(unsigned int cpu, unsigned int phase)
{
    uint64_t *table = history[cpu-1], *worker = workers[cpu-1];
    uint64_t *receipt = worker + 0xd78/8;
    memset(table, 0, sizeof history[0]);
    memset(worker, 0, sizeof workers[0]);
    unsigned int service[2] = {0, 0};
    unsigned int low = 2-cpu, turns = 0, current = 0;
    uint64_t winner = 0;
    for (unsigned int tick = 1; tick <= 160; ++tick) {
        unsigned int next = (tick+phase) % (2+phase%7) ? 1-low : low;
        turns += current != next;
        uint64_t ticket = (UINT64_C(2) << 24) | ((cpu+1) << 16) | ((current+1) << 8);
        uint64_t value = (uint64_t)turns << 24;
        ++service[current];
        value |= service[0] | (service[1] << 8);
        table[0] = table[tick] = value;
        int due = current == low && service[low] == 12;
        if (due) {
            reject(table, 0, ticket, worker);
            reject(table, cpu, ticket ^ (1u << 16), worker);
            reject(history[2-cpu], cpu, ticket, worker);
            reject(table, cpu, ticket, workers[2-cpu]);
            reject(table, cpu, ticket ^ 0x300, worker);
            table[tick-1] ^= 1;
            reject(table, cpu, ticket, worker);
            table[tick-1] ^= 1;
            table[tick] ^= 1;
            reject(table, cpu, ticket, worker);
            table[tick] ^= 1;
            *receipt = UINT64_MAX;
            reject(table, cpu, ticket, worker);
            *receipt = 0;
        }
        assert(f25(table, cpu, ticket, worker) == (uint64_t)(1+due));
        if (due) {
            assert(!winner);
            winner = value;
            ++published;
            reject(table, cpu, ticket, worker);
        }
        if (!due && winner) {
            *receipt ^= UINT64_C(1) << 24;
            reject(table, cpu, ticket, worker);
            *receipt = winner;
        }
        assert(*receipt == winner && table[0] == table[tick]);
        ++events;
        current = next;
    }
    assert(winner);
    table[0] = 0;
    reject(table, cpu, 0x02020100, worker);
    table[0] = 255;
    reject(table, cpu, 0x02020100, worker);
}

int main(void)
{
    assert((uintptr_t)history == 0x55a000 && (uintptr_t)workers == 0x5a0000);
    for (unsigned int i = 0; i < 64; ++i)
        for (unsigned int cpu = 1; cpu <= 2; ++cpu)
            model(cpu, i);
    printf("%u events, %u releases, %u refusals\n", events, published, refused);
}
