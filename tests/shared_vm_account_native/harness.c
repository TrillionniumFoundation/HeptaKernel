/* SPDX-License-Identifier: GPL-2.0-only */
/* SOURCE_ONLY. This finite harness calls only the two ordinary accounting
 * adapter exports and their one original disabled-account provider. Controller
 * reset/patch/marker records are simulated input events, not Linux operations.
 * No privileged coordinator object is linked or called. Numeric expectations
 * are checked by a separately frozen whole-set saved-data reader.
 */
#define _GNU_SOURCE 1
#include <stdint.h>
#include <inttypes.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <dirent.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

_Static_assert(CHAR_BIT == 8, "eight-bit bytes required");
_Static_assert(sizeof(unsigned int) == 4, "u32 public result");
_Static_assert(sizeof(unsigned long) == 8 && sizeof(void *) == 8, "x86-64 LP64 required");
_Static_assert(sizeof(uint64_t) == 8 && sizeof(uintptr_t) == 8, "64-bit lengths and addresses");
#if !defined(__x86_64__)
#error "the original adapter objects require x86-64"
#endif

extern uint32_t native_disk_init_vm_account_stage(uint8_t *, uint64_t, uint64_t);
extern uint32_t native_disk_init_vm_account_commit(uint8_t *, uint64_t);

enum {
    VMAT_CONTEXT = 40960, VMAT_REGION = 45056, VMAT_PAGE = 4096,
    VMAT_MAX_COMMANDS = 360, VMAT_MAX_FIXTURE = 4194304,
    VMAT_OUTPUT_HEADER = 32, VMAT_RECORD_HEADER = 64,
    VMAT_RESET = 0, VMAT_PATCH = 1, VMAT_STAGE = 2, VMAT_COMMIT = 3, VMAT_MARKER = 4
};
static unsigned current_placement, current_sequence;
static uint64_t target_entries, stage_entries, commit_entries, records_written;

static void fail(const char *message)
{
    fprintf(stderr, "{\"schema\":\"heptakernel.vm-account-component-native-failure.v1\","
            "\"status\":\"FAILED\",\"placement\":%u,\"sequence\":%u,"
            "\"message\":\"%s\"}\n", current_placement, current_sequence, message);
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

static void store32(uint8_t *p, uint32_t value)
{
    for (unsigned i = 0; i < 4; ++i) p[i] = (uint8_t)(value >> (8U * i));
}

static void store64(uint8_t *p, uint64_t value)
{
    for (unsigned i = 0; i < 8; ++i) p[i] = (uint8_t)(value >> (8U * i));
}

typedef struct {
    uint32_t operation, case_id, step_id, payload_bytes;
    uint64_t view_bytes, kind;
    const uint8_t *payload;
} command;

typedef struct {
    uint8_t *mapping, *base, *before;
    size_t offset, span;
    int initialized;
} context_region;

static uint8_t *read_fixture(const char *path, size_t *length)
{
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    need(fd >= 0, "open immutable fixture");
    struct stat before, after;
    need(fstat(fd, &before) == 0 && S_ISREG(before.st_mode) &&
         before.st_size >= 32 && before.st_size <= VMAT_MAX_FIXTURE,
         "bounded regular fixture");
    *length = (size_t)before.st_size;
    uint8_t *raw = malloc(*length);
    need(raw != NULL, "fixture allocation");
    size_t at = 0;
    while (at < *length) {
        ssize_t n = read(fd, raw + at, *length - at);
        if (n < 0 && errno == EINTR) continue;
        need(n > 0, "complete original fixture read");
        at += (size_t)n;
    }
    uint8_t extra;
    ssize_t end;
    do { end = read(fd, &extra, 1); } while (end < 0 && errno == EINTR);
    need(end == 0 && fstat(fd, &after) == 0 &&
         before.st_dev == after.st_dev && before.st_ino == after.st_ino &&
         before.st_size == after.st_size, "fixture stable identity and EOF");
    need(close(fd) == 0, "fixture close");
    return raw;
}

static int controller_range(uint32_t offset, uint32_t length)
{
    static const uint32_t ranges[][2] = {
        {280,288}, {360,368}, {8192,9280}, {16384,17472}, {32768,40960}
    };
    if (length == 0 || offset > VMAT_CONTEXT || length > VMAT_CONTEXT - offset) return 0;
    for (size_t i = 0; i < sizeof ranges / sizeof ranges[0]; ++i)
        if (offset >= ranges[i][0] && offset + length <= ranges[i][1]) return 1;
    return 0;
}

static void check_patch(const uint8_t *payload, uint32_t bytes)
{
    need(bytes >= 4, "patch count present");
    uint32_t count = load32(payload), at = 4, previous_end = 0;
    need(count > 0 && count <= 16, "bounded controller patch count");
    for (uint32_t i = 0; i < count; ++i) {
        need(at <= bytes && bytes - at >= 8, "patch header bounds");
        uint32_t offset = load32(payload + at), length = load32(payload + at + 4);
        at += 8;
        need(controller_range(offset, length) && offset >= previous_end &&
             length <= bytes - at, "sorted disjoint controller ranges");
        previous_end = offset + length;
        at += length;
    }
    need(at == bytes, "complete controller patch");
}

static uint32_t parse_commands(const uint8_t *raw, size_t bytes, command *items)
{
    need(memcmp(raw, "HKACTF01", 8) == 0 && load32(raw + 8) == 1 &&
         load32(raw + 16) == VMAT_CONTEXT && load32(raw + 20) == VMAT_REGION &&
         load32(raw + 24) == 3 && load32(raw + 28) == 0, "exact fixture header");
    uint32_t count = load32(raw + 12);
    need(count > 0 && count <= VMAT_MAX_COMMANDS, "bounded complete command count");
    size_t at = 32;
    uint32_t resets = 0, current_case = 0;
    uint64_t span = 0;
    int have_case = 0;
    for (uint32_t i = 0; i < count; ++i) {
        need(at <= bytes && bytes - at >= 32, "whole command header");
        command *c = &items[i];
        c->operation = load32(raw + at);
        c->case_id = load32(raw + at + 4);
        c->step_id = load32(raw + at + 8);
        c->payload_bytes = load32(raw + at + 12);
        c->view_bytes = load64(raw + at + 16);
        c->kind = load64(raw + at + 24);
        at += 32;
        need(c->payload_bytes <= bytes - at && c->case_id < 256 && c->step_id < 128,
             "bounded complete command payload");
        c->payload = raw + at;
        at += c->payload_bytes;
        if (c->operation == VMAT_RESET) {
            need(c->case_id == resets && c->step_id == 0 &&
                 c->payload_bytes == VMAT_CONTEXT &&
                 c->view_bytes >= VMAT_CONTEXT && c->view_bytes <= VMAT_CONTEXT + 1 &&
                 c->kind == 0, "exact new-case reset");
            current_case = c->case_id;
            span = c->view_bytes;
            have_case = 1;
            ++resets;
        } else {
            need(have_case && c->case_id == current_case, "same persistent case buffer");
            if (c->operation == VMAT_PATCH) {
                need(c->view_bytes == 0 && c->kind == 0, "controller patch fields");
                check_patch(c->payload, c->payload_bytes);
            } else if (c->operation == VMAT_STAGE || c->operation == VMAT_COMMIT) {
                need(c->payload_bytes == 0 && c->view_bytes <= span,
                     "backed mutable view argument");
                if (c->operation == VMAT_COMMIT) need(c->kind == 0, "commit has no scalar argument");
            } else {
                need(c->operation == VMAT_MARKER && c->payload_bytes == 0 &&
                     c->view_bytes == 0 && c->kind == 0, "logical marker fields");
            }
        }
    }
    need(at == bytes && resets > 0, "complete fixture, no trailing bytes");
    return count;
}

static context_region make_context(void)
{
    context_region r;
    memset(&r, 0, sizeof r);
    r.mapping = mmap(NULL, VMAT_REGION + 2U * VMAT_PAGE, PROT_NONE,
                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    need(r.mapping != MAP_FAILED, "guarded context mmap");
    r.base = r.mapping + VMAT_PAGE;
    need(mprotect(r.base, VMAT_REGION, PROT_READ | PROT_WRITE) == 0,
         "ordinary context permissions");
    r.before = malloc(VMAT_REGION);
    need(r.before != NULL, "complete before snapshot allocation");
    memset(r.base, 0x6d, VMAT_REGION);
    return r;
}

static void close_context(context_region *r)
{
    need(munmap(r->mapping, VMAT_REGION + 2U * VMAT_PAGE) == 0, "context munmap");
    free(r->before);
    memset(r, 0, sizeof *r);
}

static size_t context_location(size_t span, unsigned placement)
{
    need(span >= VMAT_CONTEXT && span <= VMAT_CONTEXT + 1U && placement < 3,
         "fixed guard placement");
    /* The one-byte oversized shape view is still backed. Its end placement
     * starts one byte earlier; no unbacked borrow is granted. */
    return placement == 0 ? 0 : placement == 1 ? VMAT_REGION - span : 1;
}

static void apply_controller_patch(context_region *r, const command *c)
{
    uint32_t at = 4, count = load32(c->payload);
    for (uint32_t i = 0; i < count; ++i) {
        uint32_t offset = load32(c->payload + at), length = load32(c->payload + at + 4);
        at += 8;
        memcpy(r->base + r->offset + offset, c->payload + at, length);
        at += length;
    }
    need(at == c->payload_bytes, "complete controller patch application");
}

static void write_all(int fd, const uint8_t *data, size_t bytes)
{
    size_t at = 0;
    while (at < bytes) {
        ssize_t n = write(fd, data + at, bytes - at);
        if (n < 0 && errno == EINTR) continue;
        need(n > 0, "complete original output write");
        at += (size_t)n;
    }
}

static void write_header(int fd, uint32_t count)
{
    uint8_t header[VMAT_OUTPUT_HEADER] = {0};
    memcpy(header, "HKACTO01", 8);
    store32(header + 8, 1);
    store32(header + 12, current_placement);
    store32(header + 16, count);
    store32(header + 20, VMAT_REGION);
    store32(header + 24, VMAT_CONTEXT);
    write_all(fd, header, sizeof header);
    need(fsync(fd) == 0, "durable output header");
}

static void save_record(int fd, const context_region *r, const command *c,
                        uint32_t status, uint64_t entry_ordinal)
{
    uint8_t header[VMAT_RECORD_HEADER] = {0};
    memcpy(header, "HKACTR01", 8);
    store32(header + 8, current_sequence);
    store32(header + 12, c->operation);
    store32(header + 16, c->case_id);
    store32(header + 20, c->step_id);
    store64(header + 24, c->view_bytes);
    store64(header + 32, c->kind);
    store32(header + 40, status);
    store32(header + 44, (uint32_t)r->offset);
    store32(header + 48, (uint32_t)r->span);
    store32(header + 52, VMAT_REGION);
    store64(header + 56, entry_ordinal);
    write_all(fd, header, sizeof header);
    write_all(fd, r->before, VMAT_REGION);
    write_all(fd, r->base, VMAT_REGION);
    need(fsync(fd) == 0, "durable complete original record");
    ++records_written;
}

static void check_target_extent(const context_region *r, const command *c, uint32_t status)
{
    if (c->operation == VMAT_STAGE) need(status <= 3, "defined stage status");
    else need(status <= 2, "defined commit status");
    int full_preservation = status == 1 || (c->operation == VMAT_COMMIT && status != 0);
    for (size_t i = 0; i < VMAT_REGION; ++i) {
        int permitted = 0;
        if (!full_preservation) {
            if (c->operation == VMAT_STAGE) {
                permitted = i >= r->offset + 1344U && i < r->offset + 1552U;
            } else {
                permitted = (i >= r->offset + 1280U && i < r->offset + 1344U) ||
                            (i >= r->offset + 1392U && i < r->offset + 1400U);
            }
        }
        need(permitted || r->base[i] == r->before[i], "target changed forbidden byte or canary");
    }
}

static void execute_command(int fd, context_region *r, const command *c)
{
    memcpy(r->before, r->base, VMAT_REGION);
    uint32_t status = UINT32_MAX;
    uint64_t entry_ordinal = 0;
    if (c->operation == VMAT_RESET) {
        r->span = (size_t)c->view_bytes;
        r->offset = context_location(r->span, current_placement);
        r->initialized = 1;
        memset(r->base, 0x6d, VMAT_REGION);
        memcpy(r->base + r->offset, c->payload, VMAT_CONTEXT);
    } else {
        need(r->initialized, "one persistent initialized case");
        if (c->operation == VMAT_PATCH) {
            apply_controller_patch(r, c);
        } else if (c->operation == VMAT_STAGE) {
            ++target_entries;
            ++stage_entries;
            entry_ordinal = target_entries;
            status = native_disk_init_vm_account_stage(r->base + r->offset,
                                                        c->view_bytes, c->kind);
        } else if (c->operation == VMAT_COMMIT) {
            ++target_entries;
            ++commit_entries;
            entry_ordinal = target_entries;
            status = native_disk_init_vm_account_commit(r->base + r->offset, c->view_bytes);
        } else {
            need(c->operation == VMAT_MARKER, "fixed logical marker");
        }
    }
    /* Preserve raw bytes before deciding status/extent. A signal in a target
     * remains a partial failed run and is never inferred to have returned. */
    save_record(fd, r, c, status, entry_ordinal);
    if (c->operation == VMAT_STAGE || c->operation == VMAT_COMMIT)
        check_target_extent(r, c, status);
}

_Static_assert(3ULL * (VMAT_OUTPUT_HEADER +
               VMAT_MAX_COMMANDS * (VMAT_RECORD_HEADER + 2ULL * VMAT_REGION))
               <= 96ULL * 1024ULL * 1024ULL, "bounded aggregate raw captures");

int main(int argc, char **argv)
{
    need(argc == 3, "fixture and fresh output directory arguments");
    need(sysconf(_SC_PAGESIZE) == VMAT_PAGE, "exact4096 byte OS pages");
    size_t fixture_bytes = 0;
    uint8_t *fixture = read_fixture(argv[1], &fixture_bytes);
    command commands[VMAT_MAX_COMMANDS];
    uint32_t count = parse_commands(fixture, fixture_bytes, commands);
    uint64_t planned_stage = 0, planned_commit = 0;
    for (uint32_t i = 0; i < count; ++i) {
        planned_stage += commands[i].operation == VMAT_STAGE;
        planned_commit += commands[i].operation == VMAT_COMMIT;
    }
    int directory = open(argv[2], O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    need(directory >= 0, "fresh output directory");
    int directory_copy = dup(directory);
    need(directory_copy >= 0, "directory check descriptor");
    DIR *listing = fdopendir(directory_copy);
    need(listing != NULL, "directory check");
    errno = 0;
    struct dirent *entry;
    while ((entry = readdir(listing)) != NULL)
        need(strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0,
             "output directory must be empty");
    need(errno == 0 && closedir(listing) == 0, "complete output directory check");
    static const char *const names[3] = {
        "placement-0.bin", "placement-1.bin", "placement-2.bin"
    };
    uint64_t complete_bytes = 0;
    for (current_placement = 0; current_placement < 3; ++current_placement) {
        int fd = openat(directory, names[current_placement],
                        O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
        need(fd >= 0, "exclusive original capture creation");
        write_header(fd, count);
        context_region region = make_context();
        for (current_sequence = 0; current_sequence < count; ++current_sequence)
            execute_command(fd, &region, &commands[current_sequence]);
        close_context(&region);
        struct stat saved;
        uint64_t expected_bytes = VMAT_OUTPUT_HEADER +
            (uint64_t)count * (VMAT_RECORD_HEADER + 2ULL * VMAT_REGION);
        need(fsync(fd) == 0 && fstat(fd, &saved) == 0 &&
             S_ISREG(saved.st_mode) && (saved.st_mode & 0777) == 0600 &&
             saved.st_size >= 0 && (uint64_t)saved.st_size == expected_bytes,
             "complete capture identity size and mode");
        need(close(fd) == 0, "capture close");
        complete_bytes += expected_bytes;
    }
    need(fsync(directory) == 0 && close(directory) == 0, "durable output directory");
    need(records_written == 3ULL * count && stage_entries == 3ULL * planned_stage &&
         commit_entries == 3ULL * planned_commit &&
         target_entries == stage_entries + commit_entries,
         "complete input command and target entry counts");
    need(complete_bytes <= 96ULL * 1024ULL * 1024ULL, "aggregate capture byte bound");
    size_t final_bytes = 0;
    uint8_t *final_fixture = read_fixture(argv[1], &final_bytes);
    need(final_bytes == fixture_bytes && memcmp(final_fixture, fixture, fixture_bytes) == 0,
         "original fixture bytes unchanged");
    free(final_fixture);
    free(fixture);
    need(printf("{\"schema\":\"heptakernel.vm-account-component-native-capture.v1\","
                "\"status\":\"NATIVE_COMPONENT_CAPTURE_COMPLETE\","
                "\"commands_per_placement\":%" PRIu32 ",\"placements\":3,"
                "\"records\":%" PRIu64 ",\"target_entries\":%" PRIu64 ","
                "\"stage_entries\":%" PRIu64 ",\"commit_entries\":%" PRIu64 ","
                "\"raw_capture_bytes\":%" PRIu64 ",\"context_bytes\":40960,"
                "\"readable_region_bytes\":45056,\"page_bytes\":4096,"
                "\"controller_events\":\"simulated_input\","
                "\"privileged_VM_entries\":0,\"numeric_qualification\":false}\n",
                count, records_written, target_entries, stage_entries, commit_entries,
                complete_bytes) >= 0 && fflush(stdout) == 0, "complete capture receipt");
    return 0;
}
