/* SPDX-License-Identifier: GPL-2.0-only */
/* SOURCE_ONLY until the frozen once-CI runs. This harness calls only the eight
 * exported wrappers from four exact, already compiled HIA objects. It computes
 * no numerical expected results. A separately frozen Python integer reader
 * checks every original input/output row and the conditional composition.
 * No actual per-CPU access, CAS, lock, IRQ change or kernel entry occurs here. */
#define _GNU_SOURCE 1
#include <stdint.h>
#include <inttypes.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

_Static_assert(CHAR_BIT == 8, "eight-bit bytes required");
_Static_assert(sizeof(unsigned int) == 4, "u32 public result");
_Static_assert(sizeof(unsigned long) == 8 && sizeof(void *) == 8, "x86-64 LP64 required");
_Static_assert(sizeof(uint64_t) == 8 && sizeof(uintptr_t) == 8, "64-bit lengths and addresses");
#if !defined(__x86_64__)
#error "the frozen original objects require x86-64"
#endif

#define DECLARE_VIEW(name) extern uint32_t name(const uint8_t *, uint64_t, uint8_t *, uint64_t)
DECLARE_VIEW(native_linux_percpu_counter_read_snapshot);
DECLARE_VIEW(native_linux_percpu_counter_read_positive_smp_snapshot);
DECLARE_VIEW(native_linux_percpu_counter_sum_smp_snapshot);
DECLARE_VIEW(native_linux_percpu_counter_sum_positive_smp_snapshot);
DECLARE_VIEW(native_linux_percpu_counter_compare_plan_snapshot);
DECLARE_VIEW(native_linux_percpu_counter_compare_exact_snapshot);
DECLARE_VIEW(native_linux_percpu_counter_add_batch_plan_snapshot);
DECLARE_VIEW(native_linux_percpu_counter_add_batch_retry_snapshot);
typedef uint32_t (*view_function)(const uint8_t *, uint64_t, uint8_t *, uint64_t);
static view_function const functions[8] = {
    native_linux_percpu_counter_read_snapshot,
    native_linux_percpu_counter_read_positive_smp_snapshot,
    native_linux_percpu_counter_sum_smp_snapshot,
    native_linux_percpu_counter_sum_positive_smp_snapshot,
    native_linux_percpu_counter_compare_plan_snapshot,
    native_linux_percpu_counter_compare_exact_snapshot,
    native_linux_percpu_counter_add_batch_plan_snapshot,
    native_linux_percpu_counter_add_batch_retry_snapshot
};

enum { PCNV_MAX_RECORDS = 20000, PCNV_MAX_INPUT = 1032, PCNV_MAX_OUTPUT = 64, PCNV_MAX_FIXTURE = 8388608 };
static size_t page_bytes;
static uint64_t entries, per_operation[8], refusals, compositions, slow_compositions, rows;
static uint32_t current_record;

static void fail(const char *message)
{
    fprintf(stderr, "{\"schema\":\"heptakernel.percpu-views-native-failure.v1\","
            "\"status\":\"FAILED\",\"record\":%" PRIu32 ",\"message\":\"%s\"}\n",
            current_record, message);
    exit(2);
}

static void need(int value, const char *message)
{
    if (!value) fail(message);
}

static uint32_t load32(const uint8_t *p)
{
    uint32_t value = 0;
    for (unsigned i = 0; i < 4; ++i) value |= (uint32_t)p[i] << (8U * i);
    return value;
}

static uint64_t load64(const uint8_t *p)
{
    uint64_t value = 0;
    for (unsigned i = 0; i < 8; ++i) value |= (uint64_t)p[i] << (8U * i);
    return value;
}

static void hex_bytes(const uint8_t *p, size_t n)
{
    static const char digits[] = "0123456789abcdef";
    for (size_t i = 0; i < n; ++i) {
        if (putchar(digits[p[i] >> 4]) == EOF || putchar(digits[p[i] & 15]) == EOF)
            fail("original stdout write failed");
    }
}

typedef struct {
    uint8_t *mapping;
    uint8_t *base;
    uint8_t *before;
    size_t bytes;
    int protection;
} region;

typedef struct {
    region *owner;
    uint8_t *pointer;
    uint64_t offset;
    uint64_t length;
} borrowed_view;

static region make_region(uint8_t fill)
{
    region r;
    r.bytes = page_bytes;
    r.mapping = mmap(NULL, page_bytes * 3, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    need(r.mapping != MAP_FAILED, "guarded mmap failed");
    r.base = r.mapping + page_bytes;
    r.before = malloc(page_bytes);
    need(r.before != NULL, "whole mapping snapshot allocation failed");
    need(mprotect(r.base, page_bytes, PROT_READ | PROT_WRITE) == 0, "initial mprotect failed");
    r.protection = PROT_READ | PROT_WRITE;
    memset(r.base, fill, page_bytes);
    memcpy(r.before, r.base, page_bytes);
    return r;
}

static void protect_region(region *r, int protection)
{
    need(mprotect(r->base, r->bytes, protection) == 0, "mprotect failed");
    r->protection = protection;
}

static void close_region(region *r)
{
    need(munmap(r->mapping, page_bytes * 3) == 0, "munmap failed");
    free(r->before);
    r->mapping = NULL;
    r->base = NULL;
    r->before = NULL;
}

static size_t location(size_t bytes, unsigned placement)
{
    need(bytes <= PCNV_MAX_INPUT && bytes + 1 <= page_bytes && placement < 3, "fixed view placement");
    /* Start and end touch an OS guard boundary. Placement2 tests unaligned
     * pointers; surrounding readable bytes remain fully checked canaries. */
    return placement == 0 ? 0 : placement == 1 ? page_bytes - bytes : 1;
}

static borrowed_view make_view(region *r, size_t bytes, unsigned placement)
{
    size_t offset = location(bytes, placement);
    borrowed_view v = {r, r->base + offset, (uint64_t)offset, (uint64_t)bytes};
    return v;
}

static int backed(const borrowed_view *v)
{
    if (v->owner == NULL || v->offset > v->owner->bytes ||
        v->length > (uint64_t)v->owner->bytes - v->offset) return 0;
    if ((uintptr_t)v->pointer != (uintptr_t)v->owner->base + (uintptr_t)v->offset) return 0;
    if (v->length > UINTPTR_MAX - (uintptr_t)v->pointer) return 0;
    return 1;
}

static const char *borrow_check(const borrowed_view *in, const borrowed_view *out)
{
    if (!backed(in) || !backed(out)) return "backing";
    if (!(in->owner->protection & PROT_READ)) return "input-permission";
    if (!(out->owner->protection & PROT_WRITE)) return "output-permission";
    uintptr_t a = (uintptr_t)in->pointer, b = (uintptr_t)out->pointer;
    if (in->length != 0 && out->length != 0 &&
        a < b + (uintptr_t)out->length && b < a + (uintptr_t)in->length) return "alias";
    return NULL;
}

static uint32_t checked_call(unsigned operation, const borrowed_view *in,
                             const borrowed_view *out, const char **refusal)
{
    need(operation < 8, "fixed export index");
    *refusal = borrow_check(in, out);
    if (*refusal != NULL) {
        ++refusals;
        return UINT32_MAX;
    }
    ++entries;
    ++per_operation[operation];
    return functions[operation](in->pointer, in->length, out->pointer, out->length);
}

static void ordinary_call(unsigned operation, unsigned stage, unsigned placement,
                          const uint8_t *input, size_t input_bytes,
                          size_t output_bytes, uint8_t *captured, int require_success)
{
    need(input_bytes <= PCNV_MAX_INPUT && output_bytes <= PCNV_MAX_OUTPUT, "bounded original call payload");
    region in = make_region(0x6d), out = make_region(0xa5);
    borrowed_view iv = make_view(&in, input_bytes, placement);
    borrowed_view ov = make_view(&out, output_bytes, placement);
    memcpy(iv.pointer, input, input_bytes);
    memcpy(in.before, in.base, page_bytes);
    protect_region(&in, PROT_READ);
    const char *refusal = NULL;
    uint64_t before_entries = entries;
    uint32_t status = checked_call(operation, &iv, &ov, &refusal);
    need(refusal == NULL && entries == before_entries + 1, "one allowed original target entry");
    need(memcmp(in.base, in.before, page_bytes) == 0, "complete readonly input mapping changed");
    need(memcmp(out.base, out.before, (size_t)ov.offset) == 0 &&
         memcmp(out.base + ov.offset + output_bytes, out.before + ov.offset + output_bytes,
                page_bytes - (size_t)ov.offset - output_bytes) == 0,
         "output canary outside the declared view changed");
    if (captured != NULL) memcpy(captured, ov.pointer, output_bytes);
    need(printf("{\"kind\":\"call\",\"record\":%" PRIu32 ",\"stage\":%u,"
                "\"operation\":%u,\"placement\":%u,\"input_hex\":\"",
                current_record, stage, operation, placement) >= 0, "stdout row prefix");
    hex_bytes(input, input_bytes);
    need(printf("\",\"output_bytes\":%zu,\"output_hex\":\"", output_bytes) >= 0, "stdout row shape");
    hex_bytes(ov.pointer, output_bytes);
    need(printf("\",\"status\":%" PRIu32 ",\"target_entries\":1,"
                "\"input_preserved\":true,\"output_outside_preserved\":true,"
                "\"mprotect_input_readonly\":true,\"guard_pages\":true}\n", status) >= 0,
         "stdout row suffix");
    ++rows;
    close_region(&out);
    close_region(&in);
    if (require_success) need(status == 0, "composition stage did not return ordinary status0");
}

static void borrow_refusal(unsigned operation, unsigned control, unsigned placement,
                           const uint8_t *input, size_t input_bytes, size_t output_bytes)
{
    need(input_bytes >= 8 && input_bytes <= PCNV_MAX_INPUT && output_bytes >= 8 &&
         output_bytes <= PCNV_MAX_OUTPUT && control >= 1 && control <= 7, "fixed negative borrow control");
    region in = make_region(0x6d), out = make_region(0xa5);
    borrowed_view iv = make_view(&in, input_bytes, placement);
    borrowed_view ov = make_view(&out, output_bytes, placement);
    memcpy(iv.pointer, input, input_bytes);
    memcpy(in.before, in.base, page_bytes);
    protect_region(&in, PROT_READ);
    if (control == 1 || control == 2) {
        /* Writable input allocation only for an invalid alias proposal; the
         * guard must stop it before any HIA wrapper is entered. */
        protect_region(&in, PROT_READ | PROT_WRITE);
        iv.offset = 64;
        iv.pointer = in.base + 64;
        ov.owner = &in;
        ov.offset = control == 1 ? 64 : 65;
        ov.pointer = in.base + ov.offset;
    } else if (control == 3) {
        protect_region(&out, PROT_READ);
    } else if (control == 4) {
        protect_region(&in, PROT_NONE);
    } else if (control == 5) {
        iv.length = UINT64_MAX;
    } else if (control == 6) {
        ov.pointer = out.base + ((size_t)ov.offset == 0 ? 1 : 0);
    } else {
        ov.length = (uint64_t)page_bytes + 1;
    }
    uint64_t before_entries = entries;
    const char *refusal = NULL;
    uint32_t status = checked_call(operation, &iv, &ov, &refusal);
    need(status == UINT32_MAX && refusal != NULL && entries == before_entries,
         "invalid borrow must be rejected before target entry");
    if (!(in.protection & PROT_READ)) protect_region(&in, PROT_READ);
    need(memcmp(in.base, in.before, page_bytes) == 0 && memcmp(out.base, out.before, page_bytes) == 0,
         "caller-refused attempt changed a complete backing mapping");
    need(printf("{\"kind\":\"borrow-refusal\",\"record\":%" PRIu32 ","
                "\"operation\":%u,\"placement\":%u,\"control\":%u,\"reason\":\"%s\","
                "\"target_entries\":0,\"input_preserved\":true,\"output_preserved\":true}\n",
                current_record, operation, placement, control, refusal) >= 0, "borrow refusal stdout");
    ++rows;
    close_region(&out);
    close_region(&in);
}

static void composed_compare(unsigned placement, const uint8_t *parameters,
                             const uint8_t *sum_input, size_t sum_bytes)
{
    need(sum_bytes >= 8 && sum_bytes % 8 == 0 && sum_bytes <= PCNV_MAX_INPUT &&
         memcmp(parameters, sum_input, 8) == 0, "captured global is shared by read and raw sum");
    uint8_t rough[8], plan_input[32], plan[16], exact_input[16], precise[8], result[8];
    ordinary_call(0, 0, placement, parameters, 8, 8, rough, 1);
    memcpy(plan_input, rough, 8);
    memcpy(plan_input + 8, parameters + 8, 24);
    ordinary_call(4, 1, placement, plan_input, sizeof plan_input, sizeof plan, plan, 1);
    uint64_t route = load64(plan);
    need(route <= 1, "planner returned an unknown numeric route");
    ++compositions;
    if (route == 0) {
        memcpy(result, plan + 8, 8);
    } else {
        ++slow_compositions;
        /* raw SUM is deliberate: positive-only SUM would erase a negative
         * precise count and cannot implement the original compare fallback. */
        ordinary_call(2, 2, placement, sum_input, sum_bytes, sizeof precise, precise, 1);
        memcpy(exact_input, precise, 8);
        memcpy(exact_input + 8, parameters + 8, 8);
        ordinary_call(5, 3, placement, exact_input, sizeof exact_input, sizeof result, result, 1);
    }
    need(printf("{\"kind\":\"composition\",\"record\":%" PRIu32 ",\"route\":%" PRIu64
                ",\"result_hex\":\"", current_record, route) >= 0, "composition row prefix");
    hex_bytes(result, sizeof result);
    need(printf("\",\"raw_sum_hex\":") >= 0, "composition sum field");
    if (route == 0) need(printf("null") >= 0, "absent precise sum");
    else {
        need(putchar('"') != EOF, "sum quote");
        hex_bytes(precise, sizeof precise);
        need(putchar('"') != EOF, "sum quote");
    }
    need(printf(",\"stages\":%u,\"sum_entries\":%u,\"exact_entries\":%u}\n",
                route == 0 ? 2U : 4U, route == 0 ? 0U : 1U, route == 0 ? 0U : 1U) >= 0,
         "composition row suffix");
    ++rows;
}

static void read_exact(FILE *f, uint8_t *data, size_t bytes)
{
    need(fread(data, 1, bytes, f) == bytes, "complete original binary fixture record");
}

int main(int argc, char **argv)
{
    need(argc == 2, "one frozen binary fixture pathname required");
    const uint16_t endian = 1;
    need(*(const uint8_t *)&endian == 1, "little-endian native ABI required");
    long observed_page = sysconf(_SC_PAGESIZE);
    need(observed_page >= 4096 && observed_page <= 65536 &&
         ((unsigned long)observed_page & ((unsigned long)observed_page - 1)) == 0, "bounded OS page size");
    page_bytes = (size_t)observed_page;
    FILE *f = fopen(argv[1], "rb");
    need(f != NULL, "original fixture open");
    uint8_t header[16];
    read_exact(f, header, sizeof header);
    static const uint8_t magic[8] = {'P','C','N','V','0','0','1',0};
    need(memcmp(header, magic, sizeof magic) == 0 && load32(header + 8) == 1, "fixture magic and version");
    uint32_t count = load32(header + 12);
    need(count > 0 && count <= PCNV_MAX_RECORDS, "fixed bounded fixture count");
    uint64_t consumed = sizeof header;
    for (uint32_t index = 1; index <= count; ++index) {
        current_record = index;
        uint8_t record[32], input[PCNV_MAX_INPUT], auxiliary[PCNV_MAX_INPUT];
        read_exact(f, record, sizeof record);
        uint32_t id = load32(record), kind = load32(record + 4), operation = load32(record + 8);
        uint32_t placement = load32(record + 12), input_bytes = load32(record + 16);
        uint32_t output_bytes = load32(record + 20), auxiliary_bytes = load32(record + 24);
        uint32_t control = load32(record + 28);
        need(id == index && kind <= 2 && operation < 8 && placement < 3 &&
             input_bytes <= PCNV_MAX_INPUT && output_bytes <= PCNV_MAX_OUTPUT && auxiliary_bytes <= PCNV_MAX_INPUT,
             "complete bounded sequential fixture header");
        consumed += sizeof record + input_bytes + auxiliary_bytes;
        need(consumed <= PCNV_MAX_FIXTURE, "entire binary fixture cap");
        read_exact(f, input, input_bytes);
        read_exact(f, auxiliary, auxiliary_bytes);
        if (kind == 0) {
            need(auxiliary_bytes == 0 && control == 0, "ordinary fixture has no hidden auxiliary data");
            ordinary_call(operation, 0, placement, input, input_bytes, output_bytes, NULL, 0);
        } else if (kind == 1) {
            need(operation == 4 && input_bytes == 32 && output_bytes == 8 && control == 0,
                 "one fixed captured compare composition shape");
            composed_compare(placement, input, auxiliary, auxiliary_bytes);
        } else {
            need(auxiliary_bytes == 0, "negative borrow fixture has no hidden auxiliary data");
            borrow_refusal(operation, control, placement, input, input_bytes, output_bytes);
        }
        if (index % 64 == 0) need(fflush(stdout) == 0, "complete progress stdout flush");
    }
    need(fgetc(f) == EOF && !ferror(f) && fclose(f) == 0, "complete fixture EOF and close");
    need(printf("{\"schema\":\"heptakernel.percpu-views-native-stream.v1\","
                "\"status\":\"NATIVE_STREAM_COMPLETE\",\"records\":%" PRIu32 ","
                "\"rows_before_summary\":%" PRIu64 ",\"target_entries\":%" PRIu64 ","
                "\"borrow_refusals\":%" PRIu64 ",\"compositions\":%" PRIu64 ","
                "\"slow_compositions\":%" PRIu64 ",\"per_operation_entries\":[",
                count, rows, entries, refusals, compositions, slow_compositions) >= 0, "summary prefix");
    for (unsigned i = 0; i < 8; ++i)
        need(printf("%s%" PRIu64, i ? "," : "", per_operation[i]) >= 0, "summary operation count");
    need(printf("],\"data_model\":\"LP64\",\"byte_order\":\"little\",\"page_bytes\":%zu,"
                "\"original_HIA_compiler_calls\":0,\"live_CPU_lock_atomic_kernel_qualified\":false}\n",
                page_bytes) >= 0 && fflush(stdout) == 0, "complete original native summary");
    return 0;
}
