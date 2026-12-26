// SPDX-License-Identifier: GPL-2.0-only
// Guard both ends of each test mapping. The privileged retirement provider is replaced.
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>

extern uint64_t native_disk_init_loader_context(uint64_t, uint64_t);

static int reserve(uintptr_t page)
{
    void *base = (void *)(page - 4096);
    return mmap(base, 12288, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0) != base;
}

int main(void)
{
    const int rw = PROT_READ | PROT_WRITE;
    uint8_t *source = (void *)0x200000, *target = (void *)0x400000;
    uint64_t *log = (void *)0x300000, *state = (void *)0x4c1630;
    uint8_t expected[4096];
    uint64_t script[3];
    if (reserve(0x200000) || reserve(0x300000) || reserve(0x400000) || reserve(0x4c1000))
        return 1;
    for (unsigned bit = 0; bit < 64; ++bit) {
        if (native_disk_init_loader_context((uintptr_t)source, 80 ^ (UINT64_C(1) << bit)) != (uint64_t)-22)
            return 2;
    }
    const uint64_t malformed[] = {0, 0xffff8, 0x100001, 0x200001, 0x200004, 0x3fffb8,
                                   0x400000, 0x400270, UINT64_MAX - 7, UINT64_MAX};
    for (unsigned i = 0; i < sizeof malformed / sizeof *malformed; ++i) {
        if (native_disk_init_loader_context(malformed[i], 80) != (uint64_t)-22)
            return 3;
    }
    if (mprotect(log, 4096, rw) || mprotect((void *)0x4c1000, 4096, rw))
        return 4;
    while (fread(script, sizeof script, 1, stdin) == 1) {
        uint64_t count = script[0], result = script[1], offset = script[2];
        if (offset > 4096 - 80 || offset % 8)
            return 5;
        memset(log, 0, 4096);
        state[0] = count;
        state[1] = UINT64_C(0xa506070809abcdef);
        log[0] = result;
        log[1] = (uintptr_t)state;
        if (!result) {
            if (mprotect(source, 4096, rw) || mprotect(target, 4096, rw))
                return 6;
            for (unsigned i = 0; i < 4096; ++i)
                source[i] = (uint8_t)(37 * i + (i >> 8) + count);
            memset(target, 0x5d, 4096);
            memcpy(expected, target, 4096);
            memcpy(expected + 0x270, source + offset, 80);
            if (mprotect(source, 4096, PROT_READ))
                return 7;
        }
        uint64_t observed = native_disk_init_loader_context((uintptr_t)source + offset, 80);
        if (observed != result || state[0] != count + 1 || state[1] != result || log[2] != 1 ||
            log[3] != 0x40e000 || log[4] != 0x41f000 || log[5] != 0x4c1640 ||
            log[6] != count + 1 || log[7] != UINT64_C(0xa506070809abcdef))
            return 8;
        if (!result && (memcmp(target, expected, 4096) || mprotect(source, 4096, PROT_NONE) ||
                        mprotect(target, 4096, PROT_NONE)))
            return 9;
        if (fwrite(&observed, sizeof observed, 1, stdout) != 1)
            return 10;
    }
    return ferror(stdin) != 0;
}
