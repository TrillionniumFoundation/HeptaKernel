/* SPDX-License-Identifier: GPL-2.0-only */
/* Ordinary PIE harness for the verbatim snapshot guard and import handoff. */
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#if !defined(__x86_64__) || !defined(__linux__)
#error "The ordinary transport harness requires Linux x86-64."
#endif
_Static_assert(sizeof(uintptr_t) == 8, "64-bit addresses required");

enum { RUNTIME_BYTES = 512, GUARD_BYTES = 32, TRANSPORT_BYTES = 35,
       CASES = 576, SEQUENCE_ATTEMPTS = 9 };
extern unsigned char transport_runtime_backing[];
extern unsigned char snapshot_call_return[];
extern uint64_t transport_entry_rsp, transport_call_rsp;
extern uint64_t transport_return_rsp, transport_exit_rsp;
extern uint64_t transport_admitted, transport_fatal, transport_fatal_status;
extern uint64_t import_prepare_transport_invoke(uint64_t snapshot_status);
extern uint64_t native_disk_init_import_prepare(void *, uint64_t);
static uint64_t case_index;

static void failure(const char *what)
{
    fprintf(stderr, "import-prepare transport case %llu: %s (errno %d)\n",
            (unsigned long long)case_index, what, errno);
    exit(90);
}

static void read_exact(void *buffer, size_t length)
{
    unsigned char *at = buffer;
    while (length) {
        ssize_t got = read(STDIN_FILENO, at, length);
        if (got < 0 && errno == EINTR) continue;
        if (got <= 0) failure("read complete input");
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
        if (wrote <= 0) failure("write complete observation");
        at += wrote;
        length -= (size_t)wrote;
    }
}

static uint64_t input_word(void)
{
    unsigned char bytes[8];
    uint64_t value = 0;
    read_exact(bytes, sizeof(bytes));
    for (unsigned i = 0; i != 8; ++i) value |= (uint64_t)bytes[i] << (8 * i);
    return value;
}

static void output_word(uint64_t value)
{
    unsigned char bytes[8];
    for (unsigned i = 0; i != 8; ++i) bytes[i] = (unsigned char)(value >> (8 * i));
    write_exact(bytes, sizeof(bytes));
}

static void check_guards(void)
{
    for (unsigned i = 0; i != GUARD_BYTES; ++i) {
        if (transport_runtime_backing[i] != 0x6b ||
            transport_runtime_backing[GUARD_BYTES + RUNTIME_BYTES + i] != 0x6b)
            failure("runtime guards changed");
    }
}

static void check_text(const unsigned char *loaded_text,
                       const unsigned char *expected_text, size_t text_bytes,
                       const unsigned char expected_transport[TRANSPORT_BYTES])
{
    if (memcmp(loaded_text, expected_text, text_bytes))
        failure("original loaded native text differs");
    if (memcmp(snapshot_call_return, expected_transport, TRANSPORT_BYTES))
        failure("loaded snapshot guard and import handoff bytes differ");
}

int main(void)
{
    unsigned char magic[8], runtime[RUNTIME_BYTES];
    unsigned char expected_transport[TRANSPORT_BYTES];
    read_exact(magic, sizeof(magic));
    if (memcmp(magic, "H97TIN01", 8)) failure("input magic");
    uint64_t count = input_word(), text_bytes = input_word();
    uint64_t export_offset = input_word(), transport_bytes = input_word();
    if (count != CASES || !text_bytes || text_bytes > 1048576 ||
        export_offset >= text_bytes || transport_bytes != TRANSPORT_BYTES)
        failure("bounded input geometry");
    unsigned char *expected_text = malloc((size_t)text_bytes);
    if (!expected_text) failure("allocate native text comparison");
    read_exact(expected_text, (size_t)text_bytes);
    read_exact(expected_transport, sizeof(expected_transport));
    uintptr_t export_address = (uintptr_t)&native_disk_init_import_prepare;
    if (export_address < export_offset) failure("native text base");
    const unsigned char *loaded_text = (const unsigned char *)(export_address - export_offset);
    check_text(loaded_text, expected_text, (size_t)text_bytes, expected_transport);
    write_exact("H97TOU01", 8);
    output_word(count);
    for (case_index = 0; case_index != count; ++case_index) {
        uint64_t reuse = input_word(), upstream_status = input_word();
        if (reuse != (uint64_t)((case_index % SEQUENCE_ATTEMPTS) != 0))
            failure("sequential root-reuse selector");
        read_exact(runtime, sizeof(runtime));
        if (reuse) {
            check_guards();
            if (memcmp(transport_runtime_backing + GUARD_BYTES, runtime, sizeof(runtime)))
                failure("previous actual root differs from next input");
        } else {
            memset(transport_runtime_backing, 0x6b, GUARD_BYTES);
            memcpy(transport_runtime_backing + GUARD_BYTES, runtime, sizeof(runtime));
            memset(transport_runtime_backing + GUARD_BYTES + RUNTIME_BYTES, 0x6b, GUARD_BYTES);
        }
        transport_entry_rsp = transport_call_rsp = 0;
        transport_return_rsp = transport_exit_rsp = 0;
        transport_admitted = transport_fatal = transport_fatal_status = 0;
        check_text(loaded_text, expected_text, (size_t)text_bytes, expected_transport);
        /* The saved scalar models the register at snapshot return. No snapshot
         * provider or import provider is called by this ordinary executable. */
        uint64_t result = import_prepare_transport_invoke(upstream_status);
        check_text(loaded_text, expected_text, (size_t)text_bytes, expected_transport);
        check_guards();
        output_word(result);
        output_word(transport_entry_rsp);
        output_word(transport_call_rsp);
        output_word(transport_return_rsp);
        output_word(transport_exit_rsp);
        output_word(transport_admitted);
        output_word(transport_fatal);
        output_word(transport_fatal_status);
        output_word((uintptr_t)(transport_runtime_backing + GUARD_BYTES));
        output_word(reuse);
        output_word(upstream_status);
        write_exact(transport_runtime_backing, RUNTIME_BYTES + 2 * GUARD_BYTES);
    }
    unsigned char extra;
    ssize_t trailing;
    do { trailing = read(STDIN_FILENO, &extra, 1); } while (trailing < 0 && errno == EINTR);
    if (trailing != 0) failure("unexpected trailing input");
    free(expected_text);
    return 0;
}
