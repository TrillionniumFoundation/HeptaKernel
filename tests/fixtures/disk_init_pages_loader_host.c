// SPDX-License-Identifier: GPL-2.0-only
// Exercise HIA sequencing in a user process with no privileged instructions.
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>

extern uint64_t native_disk_init_pages_loader(uint64_t, uint64_t, uint64_t,
                                              uint64_t, uint64_t, uint64_t);
extern uint64_t native_disk_init_loader_views(uint64_t, uint64_t, uint64_t, uint64_t);

static uint64_t status, calls;
static uint64_t *const state = (void *)0x4c1630;
static uint64_t *const log_words = (void *)0x300000;

uint64_t native_disk_init_pages_start(uint64_t early, uint64_t size, uint64_t late,
                                      uint64_t extent, uint64_t pages, uint64_t bytes)
{
    ++calls;
    if (early != 0x400070 || size != 512 || late != 0x4c11d0 || extent != 66792 ||
        pages != 0x610000 || bytes != 20480 || log_words[2] != 0)
        return UINT64_C(0xabcdefffffff0123);
    return status;
}

static int reserve(uintptr_t page)
{
    void *base = (void *)(page - 4096);
    return mmap(base, 12288, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0) != base;
}

static uint64_t dispatch(uint64_t *a)
{
    return native_disk_init_pages_loader(a[0], a[1], a[2], a[3], a[4], a[5]);
}

int main(void)
{
    uint64_t a[] = {0x400070, 600, 0x4c11d0, 66792, 0x610000, 20480};
    uint8_t *source = (void *)0x200000, *base = (void *)0x400000;
    uint64_t *request = (void *)0x4002c0;
    uint64_t script[4];
    uint8_t expected[4096];
    int rw = PROT_READ | PROT_WRITE;
    if (reserve(0x200000) || reserve(0x300000) || reserve(0x400000) || reserve(0x4c1000))
        return 1;
    // All four mappings still have PROT_NONE.
    for (unsigned slot = 0; slot < 6; ++slot) {
        for (unsigned bit = 0; bit < 64; ++bit) {
            a[slot] ^= UINT64_C(1) << bit;
            if ((slot & 1) && dispatch(a) != (uint64_t)-22)
                return 2;
            if (slot < 4 && native_disk_init_loader_views(a[0], a[1], a[2], a[3]) != (uint64_t)-22)
                return 3;
            a[slot] ^= UINT64_C(1) << bit;
        }
    }
    if (calls || mprotect(base, 4096, rw))
        return 4;
    const uint64_t bad[] = {0, 0xffff8, 0x100001, 0x200001, 0x200004, 0x3fffb8,
                            0x400000, 0x400270, UINT64_MAX - 7, UINT64_MAX};
    for (unsigned i = 0; i < sizeof bad / sizeof *bad; ++i) {
        *request = bad[i];
        if (native_disk_init_loader_views(a[0], a[1], a[2], a[3]) != (uint64_t)-22)
            return 5;
    }
    if (mprotect(log_words, 4096, rw) || mprotect((void *)0x4c1000, 4096, rw))
        return 6;
    while (fread(script, sizeof script, 1, stdin) == 1) {
        uint64_t count = script[0], result = script[2], offset = script[3];
        status = script[1];
        calls = 0;
        if (offset > 4096 - 80 || offset % 8)
            return 7;
        memset(log_words, 0, 4096);
        state[0] = count;
        state[1] = UINT64_C(0xa506070809abcdef);
        log_words[0] = result;
        log_words[1] = (uintptr_t)state;
        memset(base, 0x5d, 4096);
        *request = (uintptr_t)source + offset;
        memcpy(expected, base, 4096);
        if (!status && !result) {
            if (mprotect(source, 4096, rw))
                return 8;
            for (unsigned i = 0; i < 4096; ++i)
                source[i] = (uint8_t)(37 * i + (i >> 8) + count);
            memcpy(expected + 0x270, source + offset, 80);
            if (mprotect(source, 4096, PROT_READ))
                return 9;
        }
        if (status && mprotect(base, 4096, PROT_NONE))
            return 10;
        uint64_t observed = dispatch(a);
        if (calls != 1 || observed != (status ? status : result) || mprotect(base, 4096, rw) ||
            mprotect(source, 4096, PROT_NONE) || memcmp(base, expected, 4096))
            return 11;
        if (status) {
            if (state[0] != count || state[1] != UINT64_C(0xa506070809abcdef) || log_words[2])
                return 12;
        } else if (state[0] != count + 1 || state[1] != result || log_words[2] != 1 ||
                   log_words[3] != 0x40e000 || log_words[4] != 0x41f000 || log_words[5] != 0x4c1640 ||
                   log_words[6] != count + 1 || log_words[7] != UINT64_C(0xa506070809abcdef)) {
            return 13;
        }
        if (fwrite(&observed, sizeof observed, 1, stdout) != 1)
            return 14;
    }
    return ferror(stdin) != 0;
}
