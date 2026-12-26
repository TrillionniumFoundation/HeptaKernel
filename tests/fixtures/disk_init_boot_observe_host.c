// SPDX-License-Identifier: GPL-2.0-only
// A PIE keeps the fixed kernel data page free, even with a non-PIE Python.
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <sys/mman.h>

extern uint64_t native_disk_init_boot_observe(uint64_t, uint64_t, uint64_t, uint64_t);

int main(void)
{
    void *const page = (void *)0x400000;
    uint64_t args[4], counts[2];
    int protection = PROT_READ | PROT_WRITE;

    if (mmap(page, 4096, PROT_NONE, MAP_ANONYMOUS | MAP_PRIVATE | MAP_FIXED_NOREPLACE,
             -1, 0) != page)
        return 1;
    if (fread(counts, sizeof counts, 1, stdin) != 1)
        return 2;
    // A read or a write of runtime data on any rejected input faults here.
    for (uint64_t i = 0; i < counts[0]; ++i) {
        if (fread(args, sizeof args, 1, stdin) != 1)
            return 3;
        if (native_disk_init_boot_observe(args[0], args[1], args[2], args[3]) !=
            (uint64_t)-22)
            return 4;
    }
    if (mprotect(page, 4096, protection))
        return 5;
    for (uint64_t i = 0; i < counts[1]; ++i) {
        if (fread(page, 4096, 1, stdin) != 1)
            return 6;
        for (int j = 0; j < 6; ++j) {
            if (fread(args, sizeof args, 1, stdin) != 1)
                return 7;
            if (args[2] == 4 && mprotect(page, 4096, PROT_READ))
                return 9;
            uint64_t result = native_disk_init_boot_observe(args[0], args[1], args[2], args[3]);
            if (args[2] == 4 && mprotect(page, 4096, protection))
                return 10;
            if (fwrite(&result, sizeof result, 1, stdout) != 1 ||
                fwrite(page, 4096, 1, stdout) != 1)
                return 8;
        }
    }
    return fgetc(stdin) != EOF || ferror(stdin) || fflush(stdout) || munmap(page, 4096);
}
