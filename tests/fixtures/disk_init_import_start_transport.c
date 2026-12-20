/* SPDX-License-Identifier: GPL-2.0-only */
/* Ordinary PIE execution of the complete import-start transport. */
#define _GNU_SOURCE
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#if !defined(__linux__) || !defined(__x86_64__)
#error "The import-start transport requires ordinary Linux x86-64."
#endif
#ifndef MAP_FIXED_NOREPLACE
#define MAP_FIXED_NOREPLACE 0x100000
#endif
#ifndef TRANSPORT_CONTROL
#define TRANSPORT_CONTROL 0
#endif
_Static_assert(sizeof(uintptr_t) == 8, "64-bit addresses required");
enum { CONTROL_BYTES = 619, STATE_BYTES = 9024, GUARD_BYTES = 32,
       DISK_BYTES = 4194304, REQUEST_BYTES = 107, TRANSPORT_BYTES = 58,
       NATIVE_CASES = 576, CONTROL_CASES = 9, SEQUENCE_ATTEMPTS = 9 };
#define DISK_ADDRESS ((uintptr_t)0x800000)
extern unsigned char transport_control_backing[], transport_state_backing[];
extern unsigned char import_start_control[], state[], import_request[];
extern unsigned char snapshot_call_return[];
extern uint64_t transport_entry_rsp, transport_call_rsp;
extern uint64_t transport_return_rsp, transport_exit_rsp;
extern uint64_t transport_admitted, transport_fatal, transport_fatal_status;
extern uint64_t import_start_transport_invoke(uint64_t snapshot_status);
static uint64_t case_index, requested_status, controlled_calls;

static void failure(const char *what)
{
    fprintf(stderr, "import-start transport case %llu: %s (errno %d)\n",
            (unsigned long long)case_index, what, errno);
    exit(90);
}

#if TRANSPORT_CONTROL
uint64_t native_disk_init_import_start(const void *disk, uint64_t disk_bytes,
        void *control, uint64_t control_bytes, void *resident, uint64_t resident_bytes)
{
    if ((uintptr_t)disk != DISK_ADDRESS || disk_bytes != DISK_BYTES ||
        control != import_start_control || control_bytes != CONTROL_BYTES ||
        resident != state || resident_bytes != STATE_BYTES)
        failure("controlled coordinator arguments");
    ++controlled_calls;
    return requested_status;
}
#else
extern uint64_t native_disk_init_import_start(const void *, uint64_t, void *, uint64_t, void *, uint64_t);
extern uint64_t native_disk_init_import_prepare(void *, uint64_t);
extern uint64_t ext2_vfs_import(const void *, uint64_t, const void *, uint64_t, void *, uint64_t);
#endif

static void read_exact(void *buffer, size_t length)
{
    unsigned char *at = buffer;
    while (length) {
        ssize_t got = read(STDIN_FILENO, at, length);
        if (got < 0 && errno == EINTR) continue;
        if (got <= 0) failure("complete input read");
        at += got;
        length -= (size_t)got;
    }
}

static void write_exact(const void *buffer, size_t length)
{
    const unsigned char *at = buffer;
    while (length) {
        ssize_t wrote = write(STDOUT_FILENO, at, length);
        if (wrote < 0 && errno == EINTR) continue;
        if (wrote <= 0) failure("complete observation write");
        at += wrote;
        length -= (size_t)wrote;
    }
}

static uint64_t input_word(void)
{
    unsigned char raw[8];
    uint64_t value = 0;
    read_exact(raw, sizeof(raw));
    for (unsigned i = 0; i != 8; ++i) value |= (uint64_t)raw[i] << (8 * i);
    return value;
}

static void output_word(uint64_t value)
{
    unsigned char raw[8];
    for (unsigned i = 0; i != 8; ++i) raw[i] = (unsigned char)(value >> (8 * i));
    write_exact(raw, sizeof(raw));
}

static void *readonly_input(size_t length)
{
    void *buffer = mmap(NULL, length, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (buffer == MAP_FAILED) failure("allocate bounded comparison input");
    read_exact(buffer, length);
    if (mprotect(buffer, length, PROT_READ)) failure("protect comparison input read-only");
    return buffer;
}

static void check_guards(void)
{
    for (unsigned i = 0; i != GUARD_BYTES; ++i) {
        if (transport_control_backing[i] != 0x6b ||
            transport_control_backing[GUARD_BYTES + CONTROL_BYTES + i] != 0x6b ||
            transport_state_backing[i] != 0x6b ||
            transport_state_backing[GUARD_BYTES + STATE_BYTES + i] != 0x6b)
            failure("complete control/state outer guards");
    }
}

static int disjoint(uintptr_t a, size_t a_bytes, uintptr_t b, size_t b_bytes)
{
    if (UINTPTR_MAX - a < a_bytes || UINTPTR_MAX - b < b_bytes) return 0;
    return a + a_bytes <= b || b + b_bytes <= a;
}

static void check_mapping(void)
{
    FILE *stream = fopen("/proc/self/maps", "r");
    if (!stream) failure("read actual process mapping permissions");
    char line[2048], permissions[5];
    unsigned long long first, last;
    unsigned matches = 0;
    while (fgets(line, sizeof(line), stream)) {
        if (sscanf(line, "%llx-%llx %4s", &first, &last, permissions) != 3)
            failure("parse process mapping");
        if (first <= DISK_ADDRESS && DISK_ADDRESS + DISK_BYTES <= last) {
            if (strcmp(permissions, "r--p")) failure("disk mapping is not private read-only");
            ++matches;
        }
    }
    if (ferror(stream) || fclose(stream) || matches != 1)
        failure("unique complete read-only disk mapping");
}

static void check_complete(const unsigned char *loaded_text, const unsigned char *expected_text,
        size_t text_bytes, const unsigned char expected_transport[TRANSPORT_BYTES],
        const void *disk, const void *expected_disk, const unsigned char request[REQUEST_BYTES])
{
    if (memcmp(loaded_text, expected_text, text_bytes)) failure("complete loaded executable text changed");
    if (memcmp(snapshot_call_return, expected_transport, TRANSPORT_BYTES)) failure("verbatim transport bytes changed");
    if (memcmp(disk, expected_disk, DISK_BYTES)) failure("complete 4 MiB read-only disk changed");
    if (memcmp(import_request, request, REQUEST_BYTES) ||
        memcmp(import_start_control + 512, request, REQUEST_BYTES))
        failure("complete canonical request or 107-byte copy changed");
    check_guards();
}

int main(void)
{
    unsigned char magic[8], expected_transport[TRANSPORT_BYTES], request[REQUEST_BYTES];
    unsigned char control_before[CONTROL_BYTES], state_before[STATE_BYTES];
    read_exact(magic, sizeof(magic));
    if (memcmp(magic, "H101TIN1", 8)) failure("input magic");
    uint64_t count = input_word(), mode = input_word(), text_bytes = input_word();
    uint64_t anchor_offset = input_word(), transport_bytes = input_word();
    uint64_t caller_offset = input_word(), prepare_offset = input_word(), import_offset = input_word();
    if (count != (TRANSPORT_CONTROL ? CONTROL_CASES : NATIVE_CASES) || mode != TRANSPORT_CONTROL ||
        !text_bytes || text_bytes > 1048576 || anchor_offset >= text_bytes ||
        caller_offset >= text_bytes || transport_bytes != TRANSPORT_BYTES)
        failure("bounded complete input geometry");
    const unsigned char *expected_text = readonly_input((size_t)text_bytes);
    read_exact(expected_transport, TRANSPORT_BYTES);
    const void *expected_disk = readonly_input(DISK_BYTES);
    read_exact(request, REQUEST_BYTES);
    uintptr_t anchor = (uintptr_t)&import_start_transport_invoke;
    if (anchor < anchor_offset) failure("loaded text base");
    const unsigned char *loaded_text = (const unsigned char *)(anchor - anchor_offset);
    if ((uintptr_t)&native_disk_init_import_start != (uintptr_t)loaded_text + caller_offset)
        failure("actual coordinator export address");
#if TRANSPORT_CONTROL
    if (prepare_offset != UINT64_MAX || import_offset != UINT64_MAX)
        failure("controlled process must not claim HIA provider addresses");
#else
    if (prepare_offset >= text_bytes || import_offset >= text_bytes ||
        (uintptr_t)&native_disk_init_import_prepare != (uintptr_t)loaded_text + prepare_offset ||
        (uintptr_t)&ext2_vfs_import != (uintptr_t)loaded_text + import_offset)
        failure("actual original provider export addresses");
#endif
    void *disk = mmap((void *)DISK_ADDRESS, DISK_BYTES, PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    if (disk == MAP_FAILED) failure("exclusive MAP_FIXED_NOREPLACE disk mapping");
    if ((uintptr_t)disk != DISK_ADDRESS) {
        (void)munmap(disk, DISK_BYTES);
        failure("kernel did not honor the non-replacing requested address");
    }
    if (!disjoint(DISK_ADDRESS, DISK_BYTES, (uintptr_t)import_start_control, CONTROL_BYTES) ||
        !disjoint(DISK_ADDRESS, DISK_BYTES, (uintptr_t)state, STATE_BYTES) ||
        !disjoint((uintptr_t)import_start_control, CONTROL_BYTES, (uintptr_t)state, STATE_BYTES))
        failure("three actual public roots overlap");
    memcpy(disk, expected_disk, DISK_BYTES);
    if (mprotect(disk, DISK_BYTES, PROT_READ)) failure("protect complete disk read-only");
    check_mapping();
    write_exact("H101TOU1", 8);
    output_word(count); output_word(mode); output_word((uintptr_t)disk);
    for (case_index = 0; case_index != count; ++case_index) {
        uint64_t reuse = input_word(), snapshot_status = input_word();
        requested_status = input_word();
        read_exact(control_before, CONTROL_BYTES);
        read_exact(state_before, STATE_BYTES);
        if (reuse != (TRANSPORT_CONTROL ? 0 : case_index % SEQUENCE_ATTEMPTS != 0))
            failure("original complete sequence/reuse schedule");
        if (!TRANSPORT_CONTROL && requested_status) failure("native coordinator is not controlled");
        check_guards();
        if (reuse) {
            if (memcmp(import_start_control, control_before, CONTROL_BYTES) ||
                memcmp(state, state_before, STATE_BYTES))
                failure("previous actual roots differ from next complete saved input");
        } else {
            memcpy(import_start_control, control_before, CONTROL_BYTES);
            memcpy(state, state_before, STATE_BYTES);
        }
        check_complete(loaded_text, expected_text, (size_t)text_bytes, expected_transport, disk, expected_disk, request);
        transport_entry_rsp = transport_call_rsp = transport_return_rsp = transport_exit_rsp = 0;
        transport_admitted = transport_fatal = transport_fatal_status = controlled_calls = 0;
        uint64_t result = import_start_transport_invoke(snapshot_status);
        check_complete(loaded_text, expected_text, (size_t)text_bytes, expected_transport, disk, expected_disk, request);
        uint64_t observation[] = {result, transport_entry_rsp, transport_call_rsp,
            transport_return_rsp, transport_exit_rsp, transport_admitted, transport_fatal,
            transport_fatal_status, (uintptr_t)import_start_control, (uintptr_t)state,
            (uintptr_t)disk, reuse, snapshot_status, requested_status, controlled_calls, 2, 2, 2};
        for (unsigned i = 0; i != sizeof(observation) / sizeof(observation[0]); ++i)
            output_word(observation[i]);
        write_exact(transport_control_backing, GUARD_BYTES + CONTROL_BYTES + GUARD_BYTES);
        write_exact(transport_state_backing, GUARD_BYTES + STATE_BYTES + GUARD_BYTES);
    }
    unsigned char extra;
    ssize_t got;
    do { got = read(STDIN_FILENO, &extra, 1); } while (got < 0 && errno == EINTR);
    if (got != 0) failure("input must end at the exact final case");
    check_mapping();
    write_exact(disk, DISK_BYTES);
    write_exact("H101END1", 8);
    output_word(2);
    if (munmap(disk, DISK_BYTES)) failure("release owned disk mapping");
    return 0;
}
