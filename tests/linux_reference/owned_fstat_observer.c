/* SPDX-License-Identifier: GPL-2.0-only */
/* Finite raw Linux fstat observations on this process's own mapped buffers. */
#define _GNU_SOURCE
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

enum { PAGE_BYTES = 4096, REGION_BYTES = 8192, STAT_BYTES = 144, CASES = 37 };
_Static_assert(sizeof(struct stat) == STAT_BYTES, "x86-64 stat layout required");
static unsigned char *region;
static int live_fd, alias_fd, absent_fd;
static unsigned case_index;

static void die(const char *message)
{
    perror(message);
    exit(1);
}

static void emit(const void *data, size_t length)
{
    if (fwrite(data, 1, length, stdout) != length)
        die("write observation");
}

static void word(uint64_t value)
{
    emit(&value, sizeof(value));
}

static long subject(uint64_t descriptor, uintptr_t address)
{
    register uint64_t rdx __asm__("rdx") = UINT64_C(0x89abcdef76543210);
    register uint64_t r10 __asm__("r10") = UINT64_C(0x123456789abcdef0);
    register uint64_t r8 __asm__("r8") = UINT64_C(0xfedcba9876543210);
    register uint64_t r9 __asm__("r9") = UINT64_C(0x0123456789abcdef);
    long result;
    __asm__ volatile("syscall"
        : "=a"(result)
        : "a"((uint64_t)SYS_fstat), "D"(descriptor), "S"(address),
          "r"(rdx), "r"(r10), "r"(r8), "r"(r9)
        : "rcx", "r11", "memory");
    return result;
}

static void observe(const char *name, unsigned prefix, int protection,
                    unsigned valid, unsigned special, unsigned high_fd)
{
    struct stat reference;
    unsigned char before[REGION_BYTES], after[REGION_BYTES];
    memset(&reference, 0xa3, sizeof(reference));
    if (fstat(live_fd, &reference))
        die("reference fstat");
    for (unsigned i = 0; i < REGION_BYTES; ++i)
        region[i] = (unsigned char)((i * 37U) ^ (i >> 3) ^ (case_index * 29U));
    uint64_t offset = special ? UINT64_MAX : PAGE_BYTES - prefix;
    if (!special)
        for (unsigned i = 0; i < STAT_BYTES; ++i)
            region[offset + i] = ((unsigned char *)&reference)[i] ^ 0xffU;
    memcpy(before, region, sizeof(before));
    uint64_t descriptor = valid ? (uint64_t)live_fd : (uint64_t)absent_fd;
    if (high_fd)
        descriptor |= UINT64_C(0x13579bdf00000000);
    uintptr_t address = special == 1 ? 0 : special == 2 ? UINTPTR_MAX : (uintptr_t)(region + offset);
    off_t cursor_before = lseek(live_fd, 0, SEEK_CUR);
    off_t alias_before = lseek(alias_fd, 0, SEEK_CUR);
    if (cursor_before < 0 || alias_before < 0)
        die("cursor before");
    if (mprotect(region + PAGE_BYTES, PAGE_BYTES, protection))
        die("protect own second page");
    long result = subject(descriptor, address);
    if (mprotect(region + PAGE_BYTES, PAGE_BYTES, PROT_READ | PROT_WRITE))
        die("restore own second page");
    memcpy(after, region, sizeof(after));
    off_t cursor_after = lseek(live_fd, 0, SEEK_CUR);
    off_t alias_after = lseek(alias_fd, 0, SEEK_CUR);
    if (cursor_after < 0 || alias_after < 0)
        die("cursor after");
    word(case_index++); word(strlen(name)); emit(name, strlen(name));
    word(prefix); word((uint64_t)protection); word(valid); word(special); word(high_fd);
    word(descriptor); word(address); word(offset); word((uint64_t)result);
    word((uint64_t)cursor_before); word((uint64_t)cursor_after);
    word((uint64_t)alias_before); word((uint64_t)alias_after);
    emit(&reference, sizeof(reference)); emit(before, sizeof(before)); emit(after, sizeof(after));
}

int main(void)
{
    if (SYS_fstat != 5 || sysconf(_SC_PAGESIZE) != PAGE_BYTES)
        return 99;
    region = mmap(NULL, REGION_BYTES, PROT_READ | PROT_WRITE,
                  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (region == MAP_FAILED)
        die("map own observation pages");
    live_fd = memfd_create("heptakernel-owned-fstat-reference", MFD_CLOEXEC);
    if (live_fd < 0 || ftruncate(live_fd, 73) || lseek(live_fd, 17, SEEK_SET) != 17)
        die("create reference file");
    alias_fd = dup(live_fd);
    absent_fd = dup(live_fd);
    if (alias_fd < 0 || absent_fd < 0 || close(absent_fd))
        die("prepare descriptors");
    emit("HKFSREF1", 8); word(CASES);
    observe("full-first-page", 144, PROT_READ | PROT_WRITE, 1, 0, 0);
    observe("full-cross-page", 7, PROT_READ | PROT_WRITE, 1, 0, 0);
    static const unsigned prefixes[] = {0, 1, 2, 3, 7, 8, 15, 16, 17, 31, 63, 64, 127, 143, 144};
    for (unsigned kind = 0; kind < 2; ++kind)
        for (unsigned i = 0; i < sizeof(prefixes) / sizeof(prefixes[0]); ++i) {
            char name[64];
            snprintf(name, sizeof(name), "boundary-%s-prefix-%03u", kind ? "readonly" : "none", prefixes[i]);
            observe(name, prefixes[i], kind ? PROT_READ : PROT_NONE, 1, 0, 0);
        }
    observe("bad-fd-before-readonly", 7, PROT_READ, 0, 0, 0);
    observe("bad-fd-before-null", 0, PROT_NONE, 0, 1, 0);
    observe("valid-fd-null", 0, PROT_NONE, 1, 1, 0);
    observe("valid-fd-out-of-user-range", 0, PROT_NONE, 1, 2, 0);
    observe("high-fd-bits-ignored", 17, PROT_READ | PROT_WRITE, 1, 0, 1);
    if (case_index != CASES)
        return 98;
    emit("HKFSREND", 8);
    if (fflush(stdout) || close(alias_fd) || close(live_fd) || munmap(region, REGION_BYTES))
        die("finish observations");
    return 0;
}
