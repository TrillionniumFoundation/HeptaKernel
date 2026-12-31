/* SPDX-License-Identifier: GPL-2.0-only */
#define _GNU_SOURCE
#include <errno.h>
#include <dirent.h>
#include <fcntl.h>
#include <inttypes.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#if !defined(__x86_64__) || __BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__
#error This observer qualifies only x86-64 little-endian hosts.
#endif
_Static_assert(sizeof(void *) == 8, "LP64 pointers required");
extern uint64_t f0(uint64_t address, uint64_t expected, uint64_t desired);

enum { THREADS = 4, SUCCESSES = 1024, ATTEMPT_CAP = 65536 };
static int outfd = -1;
static size_t page_size;
static uint64_t sequential_returns, parallel_returns, unexpected_child_returns;
static unsigned sequential_cases, parallel_phases, misaligned_cases;
static const char *failure = "none";

static int fail(const char *why) { failure = why; return -1; }
static int save_bytes(const char *name, const void *data, size_t size) {
    int fd = openat(outfd, name, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0) return fail("artifact-open");
    const unsigned char *p = data;
    size_t left = size;
    while (left) {
        ssize_t n = write(fd, p, left);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) { close(fd); return fail("artifact-write"); }
        p += (size_t)n; left -= (size_t)n;
    }
    int result = fsync(fd);
    if (close(fd) != 0) result = -1;
    return result == 0 ? 0 : fail("artifact-close");
}

static FILE *new_stream(const char *name) {
    int fd = openat(outfd, name, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0) { fail("stream-open"); return NULL; }
    FILE *stream = fdopen(fd, "wb");
    if (!stream) { close(fd); fail("stream-fdopen"); }
    return stream;
}
static int close_stream(FILE *stream) {
    int result = fflush(stream);
    if (fsync(fileno(stream)) != 0) result = -1;
    if (fclose(stream) != 0) result = -1;
    return result == 0 ? 0 : fail("stream-close");
}

struct arena { unsigned char *mapping; unsigned char *page; };
static int allocate(struct arena *a, int shared) {
    a->mapping = mmap(NULL, 3 * page_size, PROT_NONE,
                      (shared ? MAP_SHARED : MAP_PRIVATE) | MAP_ANONYMOUS, -1, 0);
    if (a->mapping == MAP_FAILED) { a->mapping = NULL; return fail("mmap"); }
    a->page = a->mapping + page_size;
    if (mprotect(a->page, page_size, PROT_READ | PROT_WRITE) != 0) {
        munmap(a->mapping, 3 * page_size); a->mapping = NULL;
        return fail("mprotect");
    }
    return 0;
}
static void release(struct arena *a) {
    if (a->mapping) munmap(a->mapping, 3 * page_size);
    a->mapping = NULL;
}
static void pattern(unsigned char *page, unsigned salt) {
    for (size_t i = 0; i < page_size; ++i)
        page[i] = (unsigned char)(0xa7u ^ (unsigned)(i * 37u) ^ salt);
}

static int sequential_one(struct arena *a, FILE *stream, size_t offset,
                          uint32_t initial, uint32_t desired, int match, unsigned high) {
    unsigned id = sequential_cases;
    unsigned char *expected_map = malloc(page_size);
    if (!expected_map) return fail("sequential-allocation");
    pattern(a->page, id);
    memcpy(a->page + offset, &initial, sizeof(initial));
    memcpy(expected_map, a->page, page_size);
    uint32_t expected_low = match ? initial : (initial ^ UINT32_C(1));
    uint64_t expected_wire = expected_low;
    uint64_t desired_wire = desired;
    if (high & 1u) expected_wire |= UINT64_C(0xa5a5f00d00000000);
    if (high & 2u) desired_wire |= UINT64_C(0xc3c35aa500000000);
    char name[96];
    snprintf(name, sizeof(name), "sequential-%04u.before.bin", id);
    if (save_bytes(name, a->page, page_size)) { free(expected_map); return -1; }
    uint64_t observed = f0((uint64_t)(uintptr_t)(a->page + offset), expected_wire, desired_wire);
    ++sequential_returns;
    ++sequential_cases;
    if (match) memcpy(expected_map + offset, &desired, sizeof(desired));
    snprintf(name, sizeof(name), "sequential-%04u.after.bin", id);
    int saved = save_bytes(name, a->page, page_size);
    int memory_equal = memcmp(a->page, expected_map, page_size) == 0;
    free(expected_map);
    fprintf(stream, "{\"id\":%u,\"offset\":%zu,\"initial\":%" PRIu32
                    ",\"expected_wire\":\"%016" PRIx64 "\",\"desired_wire\":\"%016" PRIx64
                    "\",\"observed\":\"%016" PRIx64 "\",\"match\":%s,\"memory_equal\":%s}\n",
            id, offset, initial, expected_wire, desired_wire, observed,
            match ? "true" : "false", memory_equal ? "true" : "false");
    if (saved) return -1;
    if (ferror(stream)) return fail("sequential-record-write");
    if (observed != (uint64_t)initial) return fail("sequential-old-value-or-zero-extension");
    if (!memory_equal) return fail("sequential-complete-page-mismatch");
    return 0;
}

static int sequential(void) {
    const uint32_t values[] = {0, 1, UINT32_C(0x7fffffff), UINT32_C(0x80000000),
                               UINT32_C(0xfffffffe), UINT32_C(0xffffffff)};
    struct arena a = {0};
    if (allocate(&a, 0)) return -1;
    FILE *stream = new_stream("sequential.jsonl");
    if (!stream) { release(&a); return -1; }
    int result = 0;
    for (size_t i = 0; i < 6 && !result; ++i)
        for (size_t j = 0; j < 6 && !result; ++j)
            for (int match = 0; match < 2 && !result; ++match)
                for (unsigned high = 0; high < 4 && !result; ++high)
                    result = sequential_one(&a, stream, 64u + 4u * (high & 1u),
                                            values[i], values[j], match, high);
    /* Exactly four mapped bytes remain before the inaccessible upper page. */
    for (size_t i = 0; i < 6 && !result; ++i)
        for (int match = 0; match < 2 && !result; ++match)
            for (unsigned high = 0; high < 4 && !result; ++high)
                result = sequential_one(&a, stream, page_size - 4,
                                        values[i], values[5 - i], match, high);
    if (close_stream(stream)) result = -1;
    release(&a);
    return result;
}

struct child_note { uint64_t value; uint64_t returned; };
static int misaligned(void) {
    struct arena a = {0};
    if (allocate(&a, 1)) return -1;
    struct child_note *note = mmap(NULL, page_size, PROT_READ | PROT_WRITE,
                                   MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    unsigned char *before = malloc(page_size);
    FILE *stream = NULL;
    int result = 0;
    if (note == MAP_FAILED || !before) { result = fail("child-allocation"); goto done; }
    stream = new_stream("misaligned.jsonl");
    if (!stream) { result = -1; goto done; }
    for (unsigned offset = 1; offset <= 3 && !result; ++offset) {
        pattern(a.page, 0x200u + offset);
        uint32_t value = UINT32_C(0xfedcba98);
        memcpy(a.page + 64 + offset, &value, sizeof(value));
        memcpy(before, a.page, page_size);
        memset(note, 0, sizeof(*note));
        char name[96];
        snprintf(name, sizeof(name), "misaligned-%u.before.bin", offset);
        if (save_bytes(name, before, page_size)) { result = -1; break; }
        pid_t child = fork();
        if (child < 0) { result = fail("fork"); break; }
        if (!child) {
            struct rlimit no_core = {0, 0};
            if (setrlimit(RLIMIT_CORE, &no_core)) _exit(125);
            uint64_t observed = f0((uint64_t)(uintptr_t)(a.page + 64 + offset),
                                   UINT64_C(0xa5a5f00dfedcba98), UINT64_C(0xc3c35aa500000001));
            note->value = observed;
            __atomic_store_n(&note->returned, UINT64_C(1), __ATOMIC_RELEASE);
            _exit(0);
        }
        int status = 0;
        pid_t waited;
        do { waited = waitpid(child, &status, 0); } while (waited < 0 && errno == EINTR);
        if (waited != child) { result = fail("waitpid"); break; }
        uint64_t returned = __atomic_load_n(&note->returned, __ATOMIC_ACQUIRE);
        unexpected_child_returns += returned;
        ++misaligned_cases;
        int unchanged = memcmp(before, a.page, page_size) == 0;
        int signal_number = WIFSIGNALED(status) ? WTERMSIG(status) : 0;
        snprintf(name, sizeof(name), "misaligned-%u.after.bin", offset);
        int saved = save_bytes(name, a.page, page_size);
        fprintf(stream, "{\"offset\":%u,\"wait_status\":%d,\"signal\":%d,\"returned\":%" PRIu64
                        ",\"observed\":\"%016" PRIx64 "\",\"unchanged\":%s}\n",
                64 + offset, status, signal_number, returned, note->value, unchanged ? "true" : "false");
        if (saved || ferror(stream)) { result = fail("child-record-write"); break; }
        if (signal_number != SIGILL || returned || !unchanged)
            result = fail("misalignment-not-rejected-before-memory-change");
    }
done:
    if (stream && close_stream(stream)) result = -1;
    if (note != MAP_FAILED) munmap(note, page_size);
    free(before); release(&a);
    return result;
}

/* Five little-endian u64 words per actual returned native call. */
struct call_record { uint64_t index, expected, desired, observed, success; };
_Static_assert(sizeof(struct call_record) == 40, "fixed raw call record");
struct parallel_shared { uint32_t *slot; int start; int abort; };
struct worker {
    struct parallel_shared *shared;
    struct call_record *records;
    unsigned index, successes;
    uint64_t count;
    int error;
};
static void *worker_main(void *argument) {
    struct worker *w = argument;
    while (!__atomic_load_n(&w->shared->start, __ATOMIC_ACQUIRE)) sched_yield();
    uint32_t expected = __atomic_load_n(w->shared->slot, __ATOMIC_RELAXED);
    while (w->successes < SUCCESSES && !__atomic_load_n(&w->shared->abort, __ATOMIC_RELAXED)) {
        if (w->count == ATTEMPT_CAP) {
            w->error = 1; __atomic_store_n(&w->shared->abort, 1, __ATOMIC_RELAXED); break;
        }
        uint64_t expected_wire = UINT64_C(0xb6b6000000000000) | ((uint64_t)w->index << 32) | expected;
        uint64_t desired_wire = UINT64_C(0xd4d4000000000000) | ((uint64_t)w->index << 32) |
                                (uint32_t)(expected + UINT32_C(1));
        uint64_t observed = f0((uint64_t)(uintptr_t)w->shared->slot, expected_wire, desired_wire);
        struct call_record *r = &w->records[w->count];
        r->index = w->count; r->expected = expected_wire; r->desired = desired_wire;
        r->observed = observed; r->success = observed == (uint64_t)expected;
        ++w->count;
        if (observed > UINT32_MAX) {
            w->error = 2; __atomic_store_n(&w->shared->abort, 1, __ATOMIC_RELAXED); break;
        }
        if (r->success) { ++w->successes; expected = (uint32_t)(expected + UINT32_C(1)); }
        else expected = (uint32_t)observed;
    }
    return NULL;
}

static int parallel_one(unsigned phase, uint32_t base, FILE *stream) {
    struct arena a = {0};
    struct worker workers[THREADS] = {0};
    pthread_t threads[THREADS];
    unsigned created = 0;
    unsigned char *expected_page = NULL, *seen = NULL;
    struct parallel_shared shared = {0};
    int result = 0;
    if (allocate(&a, 0)) return -1;
    expected_page = malloc(page_size);
    seen = calloc(THREADS * SUCCESSES, 1);
    if (!expected_page || !seen) { result = fail("parallel-allocation"); goto done; }
    pattern(a.page, 0x400u + phase);
    shared.slot = (uint32_t *)(void *)(a.page + 68);
    memcpy(shared.slot, &base, sizeof(base));
    memcpy(expected_page, a.page, page_size);
    char name[96];
    snprintf(name, sizeof(name), "parallel-%u.before.bin", phase);
    if (save_bytes(name, a.page, page_size)) { result = -1; goto done; }
    for (unsigned i = 0; i < THREADS; ++i) {
        workers[i].shared = &shared; workers[i].index = i;
        workers[i].records = calloc(ATTEMPT_CAP, sizeof(struct call_record));
        if (!workers[i].records) { result = fail("parallel-record-allocation"); goto done; }
    }
    for (unsigned i = 0; i < THREADS; ++i) {
        if (pthread_create(&threads[i], NULL, worker_main, &workers[i])) {
            result = fail("pthread-create");
            __atomic_store_n(&shared.abort, 1, __ATOMIC_RELAXED); break;
        }
        ++created;
    }
    __atomic_store_n(&shared.start, 1, __ATOMIC_RELEASE);
    for (unsigned i = 0; i < created; ++i) {
        /* A failed join makes ownership unknown: stop without freeing live memory. */
        if (pthread_join(threads[i], NULL)) _exit(126);
    }
    uint64_t phase_returns = 0, phase_successes = 0;
    int records_ok = created == THREADS;
    for (unsigned i = 0; i < THREADS; ++i) {
        const struct worker *w = &workers[i];
        phase_returns += w->count; phase_successes += w->successes;
        snprintf(name, sizeof(name), "parallel-%u-thread-%u.calls.bin", phase, i);
        if (save_bytes(name, w->records, (size_t)w->count * sizeof(struct call_record))) result = -1;
        unsigned successful_records = 0;
        for (uint64_t j = 0; j < w->count; ++j) {
            const struct call_record *r = &w->records[j];
            if (r->index != j || r->observed > UINT32_MAX ||
                (uint32_t)r->desired != (uint32_t)((uint32_t)r->expected + UINT32_C(1)) ||
                r->success != (r->observed == (uint64_t)(uint32_t)r->expected)) records_ok = 0;
            if (r->success) {
                ++successful_records;
                uint32_t ordinal = (uint32_t)((uint32_t)r->observed - base);
                if (ordinal >= THREADS * SUCCESSES || seen[ordinal]) records_ok = 0;
                else seen[ordinal] = 1;
            }
        }
        if (w->error || w->successes != SUCCESSES || successful_records != w->successes) records_ok = 0;
        fprintf(stream, "{\"phase\":%u,\"thread\":%u,\"base\":%" PRIu32
                        ",\"returns\":%" PRIu64 ",\"successes\":%u,\"failures\":%" PRIu64 ",\"error\":%d}\n",
                phase, i, base, w->count, w->successes, w->count - w->successes, w->error);
    }
    parallel_returns += phase_returns;
    uint32_t final = (uint32_t)(base + THREADS * SUCCESSES);
    memcpy(expected_page + 68, &final, sizeof(final));
    snprintf(name, sizeof(name), "parallel-%u.after.bin", phase);
    if (save_bytes(name, a.page, page_size)) result = -1;
    for (unsigned i = 0; i < THREADS * SUCCESSES; ++i) if (seen[i] != 1) records_ok = 0;
    if (phase_successes != THREADS * SUCCESSES || memcmp(a.page, expected_page, page_size)) records_ok = 0;
    if (ferror(stream)) result = fail("parallel-summary-write");
    if (!records_ok) result = fail("parallel-value-multiset-or-complete-page");
    if (!result) ++parallel_phases;
done:
    for (unsigned i = 0; i < THREADS; ++i) free(workers[i].records);
    free(expected_page); free(seen); release(&a);
    return result;
}

int main(int argc, char **argv) {
    int result = 0;
    if (argc != 3 || strcmp(argv[1], "native")) return 64;
    long measured = sysconf(_SC_PAGESIZE);
    if (measured < 4096 || measured > 65536 || measured % 8) return 65;
    page_size = (size_t)measured;
    outfd = open(argv[2], O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    struct stat directory_stat;
    if (outfd < 0 || fstat(outfd, &directory_stat) || directory_stat.st_uid != geteuid() ||
        (directory_stat.st_mode & 0077)) return 66;
    DIR *directory = fdopendir(dup(outfd));
    if (!directory) { close(outfd); return 67; }
    struct dirent *entry;
    errno = 0;
    while ((entry = readdir(directory))) {
        if (strcmp(entry->d_name, ".") && strcmp(entry->d_name, "..")) result = -1;
    }
    if (errno) result = -1;
    if (closedir(directory)) result = -1;
    if (result) { close(outfd); return 68; }
    result = sequential();
    if (!result) result = misaligned();
    if (!result) {
        FILE *stream = new_stream("parallel.jsonl");
        if (!stream) result = -1;
        else {
            result = parallel_one(0, UINT32_C(0x7ffff800), stream);
            if (!result) result = parallel_one(1, UINT32_C(0xfffff800), stream);
            if (close_stream(stream)) result = -1;
        }
    }
    if (!result && (sequential_cases != 336 || sequential_returns != 336 ||
                    misaligned_cases != 3 || unexpected_child_returns != 0 || parallel_phases != 2))
        result = fail("final-phase-accounting");
    char summary[2048];
    int length = snprintf(summary, sizeof(summary),
        "{\"schema\":\"heptakernel.kernel-cas32-native-observer.v1\",\"status\":\"%s\","
        "\"failure\":\"%s\",\"page_bytes\":%zu,\"sequential_cases\":%u,"
        "\"sequential_native_returns\":%" PRIu64 ",\"misaligned_cases\":%u,"
        "\"unexpected_child_returns\":%" PRIu64 ",\"parallel_phases\":%u,"
        "\"parallel_native_returns\":%" PRIu64 ",\"native_returns\":%" PRIu64 ","
        "\"native_return_count_known\":true,\"threads_per_phase\":%u,"
        "\"successful_increments_per_thread\":%u,\"attempt_cap_per_thread\":%u,"
        "\"raw_call_record_bytes\":40,\"raw_call_record_words\":[\"index\",\"expected_wire\","
        "\"desired_wire\",\"observed\",\"success\"],\"raw_byte_order\":\"little\","
        "\"guest_executions\":0,\"runtime_integrated\":false,\"full_linux_acceptance\":\"HOLD\"}\n",
        result ? "FAIL" : "PASS", failure, page_size, sequential_cases, sequential_returns,
        misaligned_cases, unexpected_child_returns, parallel_phases, parallel_returns,
        sequential_returns + parallel_returns + unexpected_child_returns,
        THREADS, SUCCESSES, ATTEMPT_CAP);
    if (length < 0 || (size_t)length >= sizeof(summary)) { close(outfd); return 69; }
    if (save_bytes("summary.json", summary, (size_t)length)) { close(outfd); return 70; }
    if (fsync(outfd) || close(outfd)) return 71;
    if (fwrite(summary, 1, (size_t)length, stdout) != (size_t)length || fflush(stdout)) return 72;
    return result ? 1 : 0;
}
