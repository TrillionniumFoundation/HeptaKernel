/* SPDX-License-Identifier: GPL-2.0-only */
/* Independent Linux x86-64 syscall-63 observations using the pinned UAPI type. */
#define _GNU_SOURCE
#include <errno.h>
#include <inttypes.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/personality.h>
#include <unistd.h>
#include "uname_locked/include/uapi/linux/utsname.h"

#ifndef __x86_64__
#error This oracle is only for the native Linux x86-64 ABI.
#endif
_Static_assert(sizeof(void *) == 8, "64-bit pointers");
_Static_assert(__NEW_UTS_LEN == 64, "locked field width");
_Static_assert(sizeof(struct new_utsname) == 390, "all six fields");
_Static_assert(offsetof(struct new_utsname, sysname) == 0, "sysname offset");
_Static_assert(offsetof(struct new_utsname, nodename) == 65, "nodename offset");
_Static_assert(offsetof(struct new_utsname, release) == 130, "release offset");
_Static_assert(offsetof(struct new_utsname, version) == 195, "version offset");
_Static_assert(offsetof(struct new_utsname, machine) == 260, "machine offset");
_Static_assert(offsetof(struct new_utsname, domainname) == 325, "domainname offset");
_Static_assert(EFAULT == 14, "Linux x86-64 EFAULT");

static long raw_uname(uint64_t number, uint64_t address)
{
    __asm__ volatile("syscall" : "+a"(number) : "D"(address) : "rcx", "r11", "memory");
    return (long)number;
}

static void hex(const unsigned char *bytes, size_t size)
{
    static const char digits[] = "0123456789abcdef";
    for (size_t index = 0; index < size; ++index) {
        putchar(digits[bytes[index] >> 4]);
        putchar(digits[bytes[index] & 15]);
    }
}

struct trial {
    const char *label;
    long offset;
    uint64_t number;
    int address_kind;
    long expected;
};

int main(void)
{
    long page_bytes = sysconf(_SC_PAGESIZE);
    if (page_bytes != 4096) {
        fprintf(stderr, "oracle requires a 4096-byte x86-64 page\n");
        return 2;
    }
    struct new_utsname snapshot;
    memset(&snapshot, 0xa5, sizeof(snapshot));
    long initial = raw_uname(63, (uint64_t)(uintptr_t)&snapshot);
    if (initial != 0) {
        fprintf(stderr, "initial syscall 63 returned %ld\n", initial);
        return 2;
    }
    const unsigned char *snapshot_bytes = (const unsigned char *)&snapshot;
    const char normal_sysname[65] = "Linux";
    const char normal_machine[65] = "x86_64";
    int normal = !memcmp(snapshot.sysname, normal_sysname, 65)
              && !memcmp(snapshot.machine, normal_machine, 65);
    for (size_t field = 0; field < 6; ++field)
        normal &= snapshot_bytes[field * 65 + 64] == 0;
    errno = 0;
    int personality_value = personality(0xffffffffUL);
    int personality_errno = errno;
    normal &= personality_value >= 0
           && (personality_value & 0xff) == PER_LINUX
           && !(personality_value & UNAME26);

    unsigned char *reservation = mmap(NULL, (size_t)page_bytes * 3, PROT_NONE,
                                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (reservation == MAP_FAILED) {
        perror("mmap");
        return 2;
    }
    unsigned char *page = reservation + page_bytes;
    if (mprotect(page, (size_t)page_bytes, PROT_READ | PROT_WRITE)) {
        perror("mprotect");
        munmap(reservation, (size_t)page_bytes * 3);
        return 2;
    }
    struct trial trials[] = {
        {"first", 0, 63, 0, 0},
        {"unaligned", 1, 63, 0, 0},
        {"before-field-edge", 64, 63, 0, 0},
        {"field-edge", 65, 63, 0, 0},
        {"last-complete-record", page_bytes - 390, 63, 0, 0},
        {"high32-syscall-number", 0, (UINT64_C(1) << 32) | 63, 0, 0},
        {"cross-guard-one-byte", page_bytes - 389, 63, 0, -EFAULT},
        {"cross-guard-many-bytes", page_bytes - 1, 63, 0, -EFAULT},
        {"trailing-guard", page_bytes, 63, 0, -EFAULT},
        {"leading-guard", -1, 63, 0, -EFAULT},
        {"null", 0, 63, 1, -EFAULT},
        {"bit63-pointer", 0, 63, 2, -EFAULT},
        {"all-ones-pointer", 0, 63, 3, -EFAULT},
    };
    int failures = !normal;
    printf("{\"schema\":\"heptakernel.uname64-linux-reference.v1\","
           "\"abi\":\"native-x86_64\",\"record_bytes\":390,\"field_bytes\":65,"
           "\"field_offsets\":[0,65,130,195,260,325],\"page_bytes\":%ld,"
           "\"initial_raw_return\":%ld,\"personality_query\":%d,"
           "\"personality_errno\":%d,\"normal_personality\":%s,"
           "\"snapshot_hex\":\"",
           page_bytes, initial, personality_value, personality_errno, normal ? "true" : "false");
    hex(snapshot_bytes, sizeof(snapshot));
    printf("\",\"rows\":[");
    for (size_t index = 0; index < sizeof(trials) / sizeof(trials[0]); ++index) {
        struct trial *trial = &trials[index];
        memset(page, 0xa5, (size_t)page_bytes);
        uint64_t address = (uint64_t)(uintptr_t)page + (uint64_t)trial->offset;
        if (trial->address_kind == 1)
            address = 0;
        else if (trial->address_kind == 2)
            address = (uint64_t)(uintptr_t)page | (UINT64_C(1) << 63);
        else if (trial->address_kind == 3)
            address = UINT64_MAX;
        long result = raw_uname(trial->number, address);
        size_t changed = 0;
        for (long byte = 0; byte < page_bytes; ++byte)
            changed += page[byte] != 0xa5;
        int mismatch = result != trial->expected;
        int complete = 0, outside_unchanged = 0;
        if (result == 0 && trial->expected == 0) {
            complete = !memcmp(page + trial->offset, &snapshot, sizeof(snapshot));
            outside_unchanged = 1;
            for (long byte = 0; byte < page_bytes; ++byte)
                if ((byte < trial->offset || byte >= trial->offset + 390) && page[byte] != 0xa5)
                    outside_unchanged = 0;
            mismatch |= !complete || !outside_unchanged;
        }
        failures += mismatch;
        printf("%s{\"label\":\"%s\",\"offset\":%ld,\"number\":%" PRIu64
               ",\"address\":%" PRIu64 ",\"raw_return\":%ld,"
               "\"expected_return\":%ld,\"changed_accessible_bytes\":%zu,"
               "\"snapshot_equal\":%s,\"outside_record_unchanged\":%s,"
               "\"before_fill\":165,\"after_page_hex\":\"",
               index ? "," : "", trial->label, trial->offset, trial->number,
               address, result, trial->expected, changed,
               complete ? "true" : "false", outside_unchanged ? "true" : "false");
        hex(page, (size_t)page_bytes);
        printf("\",\"matched\":%s}", mismatch ? "false" : "true");
    }
    printf("],\"uname_calls\":%zu,\"personality_queries\":1,"
           "\"linux_efault_atomicity_asserted\":false,\"pinned_linux_kernel_executed\":false,"
           "\"status\":\"%s\"}\n",
           1 + sizeof(trials) / sizeof(trials[0]), failures ? "FAIL" : "PASS");
    if (munmap(reservation, (size_t)page_bytes * 3)) {
        perror("munmap");
        return 2;
    }
    return failures ? 1 : 0;
}
