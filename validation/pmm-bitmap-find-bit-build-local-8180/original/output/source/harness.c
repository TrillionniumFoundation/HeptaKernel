#define _GNU_SOURCE
#include <errno.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

extern uint32_t f0(const void *, uint64_t, void *, uint64_t, void *, uint64_t);
extern uint32_t pmm_integrity_baseline(const void *, uint64_t, void *, uint64_t, void *, uint64_t);

enum { PBFI_CASES = 608, PBFI_PLACEMENTS = 3, PBFI_MAX_FIXTURE = 2097152,
       PBFI_MAX_REQUEST = 25, PBFI_MAX_STATE = 8264, PBFI_MAX_UNUSED = 1 };

struct pbfi_guard {
    unsigned char *mapping, *middle, *data, *snapshot;
    size_t total, usable, length;
};

static void pbfi_need(int ok, const char *message) {
    if (!ok) {
        fprintf(stderr, "PBFI_FAILURE %s errno=%d\n", message, errno);
        exit(1);
    }
}
static uint32_t pbfi_u32(const unsigned char *p) {
    uint32_t r = 0;
    for (unsigned i = 0; i < 4; ++i) r |= (uint32_t)p[i] << (8u * i);
    return r;
}
static uint64_t pbfi_u64(const unsigned char *p) {
    uint64_t r = 0;
    for (unsigned i = 0; i < 8; ++i) r |= (uint64_t)p[i] << (8u * i);
    return r;
}
static uint32_t pbfi_oracle(const unsigned char *req, size_t qn,
                            const unsigned char *state, size_t sn) {
    if (qn != 24 || sn < 64) return 1;
    uint64_t base = pbfi_u64(req), pages = pbfi_u64(req + 8);
    uint64_t prefix = pbfi_u64(req + 16), free_pages = pbfi_u64(state + 32);
    if (pbfi_u64(state) != UINT64_C(0x314d4d504b484941) ||
        pbfi_u64(state + 8) != pages || pbfi_u64(state + 16) != base ||
        pbfi_u64(state + 24) != prefix) return 2;
    const uint64_t limit = UINT64_C(1) << 52;
    if (pages == 0 || pages > 65536 || prefix > pages ||
        (base & 4095) != 0 || base >= limit ||
        pages * 4096 > limit - base || free_pages > pages - prefix ||
        sn < 64 + (pages + 7) / 8) return 3;
    for (size_t i = 40; i < 64; ++i) if (state[i] != 0) return 4;
    uint64_t missing = 0, end = ((pages + 7) / 8) * 8;
    for (uint64_t bit = 0; bit < end; ++bit) {
        unsigned set = (state[64 + bit / 8] >> (bit % 8)) & 1u;
        if (bit < prefix && !set) return 4;
        if (bit >= pages && set) return 4;
        if (prefix <= bit && bit < pages && !set) ++missing;
    }
    return missing == free_pages ? 0 : 5;
}
static struct pbfi_guard pbfi_make(const unsigned char *raw, size_t length,
                                   unsigned placement, unsigned char canary,
                                   size_t page) {
    struct pbfi_guard g;
    size_t need = length + (placement == 2 ? 1 : 0);
    size_t pages = need ? (need + page - 1) / page : 1;
    g.usable = pages * page;
    g.total = g.usable + 2 * page;
    g.length = length;
    g.mapping = mmap(NULL, g.total, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    pbfi_need(g.mapping != MAP_FAILED, "mmap");
    g.middle = g.mapping + page;
    pbfi_need(mprotect(g.middle, g.usable, PROT_READ | PROT_WRITE) == 0, "writable initialization");
    memset(g.middle, canary, g.usable);
    if (placement == 0) g.data = g.middle;
    else if (placement == 1) g.data = g.middle + g.usable - length;
    else g.data = g.middle + 1;
    if (length) memcpy(g.data, raw, length);
    g.snapshot = malloc(g.usable);
    pbfi_need(g.snapshot != NULL, "snapshot allocation");
    memcpy(g.snapshot, g.middle, g.usable);
    pbfi_need(mprotect(g.middle, g.usable, PROT_READ) == 0, "read-only native buffers");
    return g;
}
static void pbfi_unchanged(const struct pbfi_guard *g) {
    pbfi_need(memcmp(g->snapshot, g->middle, g->usable) == 0, "whole input and canary unchanged");
}
static void pbfi_drop(struct pbfi_guard *g) {
    pbfi_unchanged(g);
    pbfi_need(munmap(g->mapping, g->total) == 0, "unmap");
    free(g->snapshot);
}
int main(int argc, char **argv) {
    pbfi_need(argc == 2, "one fixed fixture argument");
    long measured_page = sysconf(_SC_PAGESIZE);
    pbfi_need(measured_page == 4096, "4096-byte native guard page");
    size_t page = (size_t)measured_page;
    FILE *file = fopen(argv[1], "rb");
    pbfi_need(file != NULL, "fixture open");
    unsigned char *fixture = malloc(PBFI_MAX_FIXTURE + 1u);
    pbfi_need(fixture != NULL, "fixture allocation");
    size_t bytes = fread(fixture, 1, PBFI_MAX_FIXTURE + 1u, file);
    pbfi_need(!ferror(file) && bytes <= PBFI_MAX_FIXTURE && feof(file), "bounded complete fixture");
    pbfi_need(fclose(file) == 0, "fixture close");
    pbfi_need(bytes >= 16 && memcmp(fixture, "PMMFBT01", 8) == 0 &&
              pbfi_u32(fixture + 8) == PBFI_CASES && pbfi_u32(fixture + 12) == 0,
              "fixed fixture header");
    size_t at = 16;
    uint64_t baseline_entries = 0, candidate_entries = 0;
    for (uint32_t id = 0; id < PBFI_CASES; ++id) {
        pbfi_need(at <= bytes && bytes - at >= 24, "complete record header");
        uint32_t row = pbfi_u32(fixture + at), qn = pbfi_u32(fixture + at + 4);
        uint32_t sn = pbfi_u32(fixture + at + 8), un = pbfi_u32(fixture + at + 12);
        uint32_t expected = pbfi_u32(fixture + at + 16), reserved = pbfi_u32(fixture + at + 20);
        at += 24;
        pbfi_need(row == id && qn <= PBFI_MAX_REQUEST && sn <= PBFI_MAX_STATE &&
                  un <= PBFI_MAX_UNUSED && expected <= 5 && reserved == 0,
                  "exact bounded record");
        size_t payload = (size_t)qn + sn + un;
        pbfi_need(at <= bytes && payload <= bytes - at, "complete record payload");
        const unsigned char *request = fixture + at, *state = request + qn, *unused = state + sn;
        at += payload;
        pbfi_need(pbfi_oracle(request, qn, state, sn) == expected, "independent linear oracle");
        for (unsigned placement = 0; placement < PBFI_PLACEMENTS; ++placement) {
            struct pbfi_guard q = pbfi_make(request, qn, placement, 0xc3, page);
            struct pbfi_guard s = pbfi_make(state, sn, placement, 0xa5, page);
            struct pbfi_guard u = pbfi_make(unused, un, placement, 0xb7, page);
            ++baseline_entries;
            uint32_t baseline = pmm_integrity_baseline(q.data, qn, s.data, sn, u.data, un);
            pbfi_unchanged(&q); pbfi_unchanged(&s); pbfi_unchanged(&u);
            ++candidate_entries;
            uint32_t candidate = f0(q.data, qn, s.data, sn, u.data, un);
            pbfi_unchanged(&q); pbfi_unchanged(&s); pbfi_unchanged(&u);
            printf("PBFI,%" PRIu32 ",%u,%" PRIu32 ",%" PRIu32 ",%" PRIu32 "\n",
                   id, placement, expected, baseline, candidate);
            pbfi_need(fflush(stdout) == 0, "flush complete result");
            pbfi_need(baseline == expected && candidate == expected, "original and candidate result");
            pbfi_drop(&u); pbfi_drop(&s); pbfi_drop(&q);
        }
    }
    pbfi_need(at == bytes && baseline_entries == 1824 && candidate_entries == 1824,
              "complete fixture and exact native entries");
    printf("DONE,%u,%u,%" PRIu64 ",%" PRIu64 ",%" PRIu64 "\n",
           (unsigned)PBFI_CASES, (unsigned)PBFI_PLACEMENTS, baseline_entries, candidate_entries,
           baseline_entries + candidate_entries);
    pbfi_need(fflush(stdout) == 0, "flush final count");
    free(fixture);
    return 0;
}
