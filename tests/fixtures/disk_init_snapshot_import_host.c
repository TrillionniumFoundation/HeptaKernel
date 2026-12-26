// SPDX-License-Identifier: GPL-2.0-only
// Run the actual sector loop in a separate PIE with fixed, guarded pages.
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>

#if VIEWS
extern uint64_t native_disk_init_snapshot_views(uint64_t, uint64_t, uint64_t, uint64_t);

static uint64_t invoke(uint64_t runtime, uint64_t bytes)
{
    return native_disk_init_snapshot_views(runtime, bytes, 0x5f0000, 256);
}
#else
extern uint64_t native_disk_init_snapshot_import(uint64_t, uint64_t);
#define invoke native_disk_init_snapshot_import
#endif

static int reserve(uintptr_t at, size_t bytes)
{
    void *base = (void *)(at - 4096);
    return mmap(base, bytes + 8192, PROT_NONE,
                MAP_ANONYMOUS | MAP_PRIVATE | MAP_FIXED_NOREPLACE, -1, 0) != base;
}

int main(void)
{
    const size_t size = 4194304;
    const int rw = PROT_READ | PROT_WRITE;
    const uintptr_t runtime = 0x400070;
    uint8_t *page = (void *)0x400000, *dma_page = (void *)0x5e8000, *disk = (void *)0x800000;
    uint8_t *sector = dma_page + 512;
    uint64_t *ctx = (void *)0x5f0000;
    uint64_t script[7], expected_ctx[512];
    uint8_t expected_page[4096];

    if (reserve(0x400000, 4096) || reserve(0x5e8000, 4096) ||
        reserve(0x5f0000, 4096) || reserve(0x800000, size))
        return 1;
    for (unsigned bit = 0; bit < 64; bit++) {
        uint64_t flip = (uint64_t)1 << bit;
#if VIEWS
        if (native_disk_init_snapshot_views(runtime, 512, 0x5f0000 ^ flip, 256) != (uint64_t)-22 ||
            native_disk_init_snapshot_views(runtime, 512, 0x5f0000, 256 ^ flip) != (uint64_t)-22)
            return 10;
#endif
        if (invoke(runtime ^ flip, 512) != (uint64_t)-22 ||
            invoke(runtime, 512 ^ flip) != (uint64_t)-22)
            return 2;
    }
    if (mprotect(page, 4096, rw) || mprotect(ctx, 4096, rw) ||
        mprotect(dma_page, 4096, rw) || mprotect(disk, size, rw))
        return 3;
    for (unsigned i = 0; i < 512; i++)
        sector[i] = (i * 37 + (i >> 8)) & 255;
    if (mprotect(dma_page, 4096, PROT_READ))
        return 4;
    while (fread(script, sizeof script, 1, stdin) == 1) {
        uint64_t initial = script[0], status = script[5], completed = script[6];
        uint64_t next = initial + 1, phase = 4;
        memset(page, 0xac, 4096);
        memcpy(page + 112 + 56, &initial, 8);
        memcpy(expected_page, page, 4096);
        memset(ctx, 0, 4096);
        ctx[4] = script[1];
        ctx[5] = script[2];
        ctx[7] = script[3];
        ctx[10] = script[4];
        memcpy(expected_ctx, ctx, 4096);
        expected_ctx[0] = 1;
        if (!script[1] && script[4] >= 8192) {
            expected_ctx[1] = completed ? 8192 : 1;
            if (!script[2])
                expected_ctx[3] = completed ? 8192 : (script[3] ? 1 : 1000000);
        }
        memset(disk, 0xa5, size);
        if (!completed && (mprotect(disk, size, PROT_NONE) || mprotect(page, 4096, PROT_NONE)))
            return 5;
        uint64_t result = invoke(runtime, 512);
        if (!completed && (mprotect(page, 4096, rw) || mprotect(disk, size, rw)))
            return 6;
        if (completed) {
            memcpy(expected_page + 112 + 16, &phase, 8);
            memcpy(expected_page + 112 + 56, &next, 8);
            for (unsigned i = 0; i < 8192; i++)
                if (memcmp(disk + 512 * i, sector, 512))
                    return 7;
        }
        if (result != status || memcmp(page, expected_page, 4096) || memcmp(ctx, expected_ctx, 4096))
            return 8;
        if (fwrite(&result, sizeof result, 1, stdout) != 1)
            return 9;
    }
    return ferror(stdin) || fflush(stdout);
}
