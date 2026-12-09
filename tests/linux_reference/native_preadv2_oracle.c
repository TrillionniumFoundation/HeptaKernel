/* SPDX-License-Identifier: GPL-2.0-only */
/* Host Linux oracle transport only. No HeptaKernel target implementation. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/stat.h>
#include <unistd.h>

enum { PAGE = 4096 };
static const uintptr_t user_base = 0x600000;
static uint64_t case_index;

static void failure(const char *what) {
    fprintf(stderr, "native-preadv2 Linux oracle case %llu: %s: %s\n",
            (unsigned long long)case_index, what, strerror(errno));
    exit(90);
}
static void read_exact(int fd, void *buffer, size_t length) {
    unsigned char *at = buffer;
    while (length) {
        ssize_t got = read(fd, at, length);
        if (got < 0 && errno == EINTR) continue;
        if (got <= 0) failure("read input");
        at += got;
        length -= (size_t)got;
    }
}
static void write_exact(int fd, const void *buffer, size_t length) {
    const unsigned char *at = buffer;
    while (length) {
        ssize_t got = write(fd, at, length);
        if (got < 0 && errno == EINTR) continue;
        if (got <= 0) failure("write output");
        at += got;
        length -= (size_t)got;
    }
}
static uint64_t input_word(void) {
    unsigned char bytes[8];
    uint64_t value = 0;
    read_exact(STDIN_FILENO, bytes, sizeof(bytes));
    for (unsigned i = 0; i < 8; ++i) value |= (uint64_t)bytes[i] << (8 * i);
    return value;
}
static void output_word(uint64_t value) {
    unsigned char bytes[8];
    for (unsigned i = 0; i < 8; ++i) bytes[i] = (unsigned char)(value >> (8 * i));
    write_exact(STDOUT_FILENO, bytes, sizeof(bytes));
}
/* The subject call uses raw registers, never libc's positional I/O wrapper.
 * On native x86-64 R10 contains the complete signed offset; R8 is pos_h, and R9 carries raw flags including ignored high bits. */
static int64_t raw_vector(uint64_t number, uint64_t fd, uint64_t pointer,
                          uint64_t vectors, uint64_t offset, uint64_t pos_h, uint64_t rw_flags) {
    register uint64_t r10 __asm__("r10") = offset;
    register uint64_t r8 __asm__("r8") = pos_h;
    register uint64_t r9 __asm__("r9") = rw_flags;
    int64_t result;
    __asm__ volatile("syscall" : "=a"(result)
                     : "a"(number), "D"(fd), "S"(pointer), "d"(vectors),
                       "r"(r10), "r"(r8), "r"(r9)
                     : "rcx", "r11", "memory");
    return result;
}
int main(void) {
#if !defined(__x86_64__)
#error "This reference is the ordinary Linux x86-64 ABI."
#endif
    unsigned char magic[8], file_page[PAGE], user_page[PAGE], contents[8193];
    _Static_assert(sizeof(long) == 8, "Native x86-64 long must be 64 bits.");
    if (SYS_preadv2 != 327 || SYS_pwritev2 != 328) return 92;
    read_exact(STDIN_FILENO, magic, sizeof(magic));
    if (memcmp(magic, "HIA2REQ1", 8)) return 93;
    uint64_t count = input_word();
    if (count > 4096) return 94;
    void *mapping = mmap((void *)(user_base - PAGE), 3 * PAGE, PROT_NONE,
                         MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    if (mapping != (void *)(user_base - PAGE)) failure("fixed fresh user window");
    if (mprotect((void *)user_base, PAGE, PROT_READ | PROT_WRITE)) failure("user window protection");
    write_exact(STDOUT_FILENO, "HIA2RES1", 8);
    output_word(count);
    for (case_index = 0; case_index < count; ++case_index) {
        uint64_t number = input_word(), raw_fd = input_word(), pointer = input_word();
        uint64_t vectors = input_word(), mode = input_word(), flags = input_word();
        uint64_t initial_cursor = input_word(), size = input_word();
        uint64_t offset = input_word(), pos_h = input_word(), rw_flags = input_word();
        if ((number != 327 && number != 328) || mode < 1 || mode > 3 ||
            (flags != 0 && flags != 1024) || size > PAGE) return 95;
        read_exact(STDIN_FILENO, file_page, PAGE);
        read_exact(STDIN_FILENO, user_page, PAGE);
        int witness = memfd_create("heptakernel-preadv2-reference", MFD_CLOEXEC);
        if (witness < 0) failure("memfd_create");
        write_exact(witness, file_page, (size_t)size);
        char path[64];
        if (snprintf(path, sizeof(path), "/proc/self/fd/%d", witness) < 0) return 96;
        int fd = open(path, (int)(mode - 1) | (flags ? O_APPEND : 0));
        if (fd < 0) failure("open subject description");
        if (lseek(fd, (off_t)initial_cursor, SEEK_SET) != (off_t)initial_cursor) failure("initial cursor");
        int alias = dup(fd);
        if (alias < 0) failure("duplicate subject description");
        memcpy((void *)user_base, user_page, PAGE);
        uint64_t actual_fd = (uint32_t)raw_fd == 0
            ? (uint64_t)fd | (raw_fd & UINT64_C(0xffffffff00000000)) : UINT64_MAX;
        int64_t result = raw_vector(number, actual_fd, pointer, vectors, offset, pos_h, rw_flags);
        off_t cursor = lseek(fd, 0, SEEK_CUR);
        if (cursor < 0) failure("observed cursor");
        off_t alias_cursor = lseek(alias, 0, SEEK_CUR);
        if (alias_cursor != cursor) failure("shared cursor disagreement");
        struct stat st;
        if (fstat(witness, &st) || st.st_size < 0 || st.st_size > (off_t)sizeof(contents))
            failure("full observed file exceeds oracle scope");
        ssize_t actual_size = pread(witness, contents, (size_t)st.st_size, 0);
        if (actual_size != st.st_size) failure("full observed file");
        output_word(case_index);
        output_word((uint64_t)result);
        output_word((uint64_t)cursor);
        output_word((uint64_t)actual_size);
        output_word((uint64_t)alias_cursor);
        int after_flags = fcntl(fd, F_GETFL), alias_flags = fcntl(alias, F_GETFL);
        if (after_flags < 0 || alias_flags < 0) failure("observed shared status flags");
        output_word((uint64_t)(after_flags & O_APPEND));
        output_word((uint64_t)(alias_flags & O_APPEND));
        write_exact(STDOUT_FILENO, contents, (size_t)actual_size);
        write_exact(STDOUT_FILENO, (void *)user_base, PAGE);
        if (close(alias) || close(fd) || close(witness)) failure("close private descriptions");
    }
    if (munmap(mapping, 3 * PAGE)) failure("unmap private window");
    return 0;
}

