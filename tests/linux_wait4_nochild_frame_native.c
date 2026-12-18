/* SPDX-License-Identifier: GPL-2.0-only
 * Finite ordinary-host regression for the UNPROMOTED no-child bridge candidate.
 * This does not execute architectural entry, a guest, or the default kernel.
 * Four existing external imports are fail-if-reached sentinels. Every expected
 * wait4/identity/refusal path must stay inside the candidate object.
 * All pointer/length roots are disjoint live allocations. Raw frame words are
 * data, never CPU state; status/rusage words are null or inside live user bytes.
 */
#include <stdint.h>
#include <stddef.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "linux_wait4_nochild_reference.h"

_Static_assert(sizeof(uint64_t) == 8 && sizeof(uint32_t) == 4, "fixed widths");
_Static_assert(UINTPTR_MAX == UINT64_MAX, "x86-64 pointer carrier");
extern uint32_t native_vfs_frame_bridge(void *, size_t, void *, size_t, void *, size_t);
/* Observe full RAX without changing the HIA export's declared u32 result. */
extern uint64_t observe_frame_bridge_rax(void *, size_t, void *, size_t, void *, size_t)
    __asm__("native_vfs_frame_bridge");

enum { G = 16, RAW = 160, USER = 4096, CONTEXT = 13712, WORK_AT = 320,
       WORK_BYTES = 544, SAVED_AT = 13536, ADAPTER_AT = 13664, PROCESS_AT = 13680 };
_Alignas(16) static unsigned char raw_box[G + RAW + 1 + G];
_Alignas(16) static unsigned char user_box[G + USER + 1 + G];
_Alignas(16) static unsigned char context_box[G + CONTEXT + 1 + G];
static unsigned char expected_raw[sizeof raw_box];
static unsigned char expected_user[sizeof user_box];
static unsigned char expected_context[sizeof context_box];
static uint64_t imports_reached[4], entries, wait_entries, identity_entries;
static uint64_t shape_entries, stopped_entries, frame_entries, reference_calls;
static uint64_t echild_entries, einval_entries, esrch_entries, scope_entries;
static uint64_t root_checks, root_bytes, fingerprint = UINT64_C(14695981039346656037);
static uint64_t rng_state = UINT64_C(0xa0761d6478bd642f);
static uint64_t case_number, case_pid, case_options;
static const char *case_group = "initial";

static unsigned char *raw(void) { return raw_box + G; }
static unsigned char *user(void) { return user_box + G; }
static unsigned char *context(void) { return context_box + G; }
static unsigned char *eraw(void) { return expected_raw + G; }
static unsigned char *econtext(void) { return expected_context + G; }
static void fail(const char *why)
{
    fprintf(stderr, "FAIL %s: group=%s entry=%" PRIu64
            " nr=%016" PRIx64 " pid=%016" PRIx64 " options=%016" PRIx64 "\n",
            why, case_group, entries, case_number, case_pid, case_options);
    exit(1);
}
static void need(int value, const char *why) { if (!value) fail(why); }
static uint64_t get64(const unsigned char *p)
{
    uint64_t result = 0;
    for (unsigned i = 0; i != 8; ++i) result |= (uint64_t)p[i] << (8u * i);
    return result;
}
static void put64(unsigned char *p, uint64_t value)
{
    for (unsigned i = 0; i != 8; ++i) p[i] = (unsigned char)(value >> (8u * i));
}
static void fill_pattern(unsigned char *p, size_t n, unsigned seed)
{
    for (size_t i = 0; i != n; ++i)
        p[i] = (unsigned char)((uint64_t)i * 37u + (uint64_t)seed * 19u + 0x5du);
}
static void reset(unsigned seed)
{
    fill_pattern(raw_box, sizeof raw_box, seed);
    fill_pattern(user_box, sizeof user_box, seed + 1u);
    fill_pattern(context_box, sizeof context_box, seed + 2u);
    memset(context() + PROCESS_AT, 0, 32);
}
static void make_frame(uint64_t nr, uint64_t pid, uint64_t options, unsigned seed)
{
    case_number = nr; case_pid = pid; case_options = options;
    for (unsigned i = 0; i != 20; ++i)
        put64(raw() + i * 8u, UINT64_C(0xd6e8feb86659fd93) ^ (UINT64_C(0x0102040810204080) * i));
    put64(raw() + 112, nr);
    put64(raw() + 72, pid);
    put64(raw() + 88, options);
    uint64_t status = 0, usage = 0;
    if (seed & 1u) status = (uint64_t)(uintptr_t)(user() + ((seed & 2u) ? 4092 : 32));
    if (seed & 2u) usage = (uint64_t)(uintptr_t)(user() + ((seed & 1u) ? 3952 : 256));
    put64(raw() + 80, status);
    put64(raw() + 40, usage);
    put64(raw() + 120, UINT64_C(0x40000180));
    put64(raw() + 96, UINT64_C(0x40000180));
    put64(raw() + 128, 0x43);
    put64(raw() + 136, 0x202);
    put64(raw() + 32, 0x202);
    put64(raw() + 144, UINT64_C(0x40002f80));
    put64(raw() + 152, 0x3b);
}
static void snapshot(void)
{
    memcpy(expected_raw, raw_box, sizeof raw_box);
    memcpy(expected_user, user_box, sizeof user_box);
    memcpy(expected_context, context_box, sizeof context_box);
}
static void capture_expected(void)
{
    static const unsigned offsets[16] = {112,104,64,72,80,88,56,48,40,24,16,8,0,96,32,144};
    for (unsigned i = 0; i != 16; ++i)
        memcpy(econtext() + SAVED_AT + i * 8u, raw() + offsets[i], 8);
}
static void publish_expected(uint64_t result)
{
    put64(econtext() + ADAPTER_AT, 1);
    put64(econtext() + ADAPTER_AT + 8, result);
    put64(eraw() + 112, result);
}
static void check_region(const unsigned char *actual, const unsigned char *expected,
                         size_t bytes, const char *name)
{
    ++root_checks; root_bytes += bytes;
    if (memcmp(actual, expected, bytes)) {
        for (size_t i = 0; i != bytes; ++i) {
            if (actual[i] != expected[i]) {
                fprintf(stderr, "%s byte=%zu actual=%02x expected=%02x\n",
                        name, i, (unsigned)actual[i], (unsigned)expected[i]);
                break;
            }
        }
        fail("whole allocated root or adjacent guard mismatch");
    }
}
static void enter(size_t rn, size_t un, size_t cn, uint64_t wanted_control)
{
    uint64_t actual_control = observe_frame_bridge_rax(raw(), rn, user(), un, context(), cn);
    ++entries;
    need(actual_control == wanted_control, "full RAX bridge control");
    for (unsigned i = 0; i != 4; ++i) need(imports_reached[i] == 0, "external import reached");
    check_region(raw_box, expected_raw, sizeof raw_box, "raw");
    check_region(user_box, expected_user, sizeof user_box, "user");
    check_region(context_box, expected_context, sizeof context_box, "context");
    need(pinned_forbidden_copyouts == 0, "reference attempted copyout");
}
static int32_t signed_low32(uint64_t bits)
{
    uint32_t low = (uint32_t)bits;
    int64_t value = low < UINT32_C(0x80000000)
        ? (int64_t)low : (int64_t)low - INT64_C(4294967296);
    return (int32_t)value;
}
static uint64_t independent_result(uint64_t pid_bits, uint64_t option_bits)
{
    int32_t pid = signed_low32(pid_bits), options = signed_low32(option_bits);
    long linux_result = pinned_linux_kernel_wait4(pid,
        (int *)(uintptr_t)get64(raw() + 80), options,
        (struct rusage *)(uintptr_t)get64(raw() + 40));
    ++reference_calls;
    /* Independent explicit unsigned derivation checks reference precedence. */
    uint32_t option32 = (uint32_t)option_bits;
    uint32_t legal = UINT32_C(0xe000000b);
    long independently_expected = (option32 & ~legal) ? -22
        : (pid == INT32_MIN ? -3 : -10);
    need(linux_result == independently_expected, "fixed Linux front-end/reference disagreement");
    if (linux_result == -22) { ++einval_entries; return (uint64_t)linux_result; }
    if (linux_result == -3) { ++esrch_entries; return (uint64_t)linux_result; }
    need(linux_result == -10, "empty-child reference result");
    if (option32 <= 1 && (pid == -1 || pid > 0)) {
        ++echild_entries;
        return (uint64_t)linux_result;
    }
    ++scope_entries;
    return UINT64_C(18446744073709551578); /* Intentional subset -ENOSYS. */
}
static void wait_work_expected(uint64_t pid, uint64_t options, uint64_t result)
{
    unsigned char *work = econtext() + WORK_AT;
    memset(work, 0, WORK_BYTES);
    for (unsigned i = 0; i != 4; ++i) put64(work + i * 8u, 1);
    put64(work + 32, pid);
    put64(work + 40, options);
    put64(work + 64, UINT64_C(3544386011129792840));
    for (unsigned i = 1; i != 6; ++i) put64(work + 64 + i * 8u, 1);
    if (result != UINT64_C(18446744073709551606)) return;
    unsigned char *q = work + 192, *plan = work + 256;
    for (unsigned i = 0; i != 4; ++i) put64(q + i * 8u, 1);
    uint32_t pid32 = (uint32_t)pid;
    put64(q + 32, pid32 == UINT32_MAX ? 0 : 1);
    put64(q + 40, pid32 == UINT32_MAX ? 0 : pid32);
    put64(q + 48, (uint32_t)options);
    static const uint64_t header[8] = {
        UINT64_C(3544421242746521928), 1, 64, 128, 288, 2,
        UINT64_C(18446744073709551606), 0
    };
    for (unsigned i = 0; i != 8; ++i) put64(plan + i * 8u, header[i]);
    memcpy(plan + 64, q, 64);
    memcpy(plan + 128, work + 64, 128);
    put64(plan + 264, 1);
}
static void fingerprint_word(uint64_t word)
{
    for (unsigned i = 0; i != 8; ++i) {
        fingerprint ^= (unsigned char)(word >> (8u * i));
        fingerprint *= UINT64_C(1099511628211);
    }
}
static void wait_case(uint64_t nr, uint64_t pid, uint64_t options, unsigned seed, int fresh)
{
    if (fresh) reset(seed);
    make_frame(nr, pid, options, seed);
    snapshot();
    uint64_t result = independent_result(pid, options);
    capture_expected();
    wait_work_expected(pid, options, result);
    publish_expected(result);
    enter(RAW, USER, CONTEXT, 0);
    ++wait_entries;
    fingerprint_word(nr); fingerprint_word(pid);
    fingerprint_word(options); fingerprint_word(result);
}
static uint64_t random_word(void)
{
    rng_state = rng_state * UINT64_C(6364136223846793005) + UINT64_C(1442695040888963407);
    return rng_state;
}
static void wait_corpus(void)
{
    static const uint32_t pids[10] = {0,1,2,17,1024,UINT32_C(0x7fffffff),
        UINT32_C(0x80000000),UINT32_C(0x80000001),UINT32_C(0xfffffffe),UINT32_MAX};
    static const uint32_t legal_bits[6] = {1,2,8,UINT32_C(0x20000000),
        UINT32_C(0x40000000),UINT32_C(0x80000000)};
    static const uint64_t carriers[4] = {0,UINT64_C(0x0000000100000000),
        UINT64_C(0x89abcdef00000000),UINT64_C(0xffffffff00000000)};
    uint32_t options[142]; unsigned count = 0;
    for (unsigned bits = 0; bits != 64; ++bits) {
        uint32_t value = 0;
        for (unsigned b = 0; b != 6; ++b) if ((bits >> b) & 1u) value |= legal_bits[b];
        options[count++] = value;
    }
    static const uint32_t bases[3] = {0,1,UINT32_C(0xe000000b)};
    for (unsigned bit = 0; bit != 32; ++bit) {
        uint32_t mask = UINT32_C(1) << bit;
        if (mask & UINT32_C(0xe000000b)) continue;
        for (unsigned j = 0; j != 3; ++j) options[count++] = mask | bases[j];
    }
    need(count == 142, "option corpus count");
    case_group = "pid-option-carriers";
    unsigned seed = 1;
    for (unsigned p = 0; p != 10; ++p)
        for (unsigned o = 0; o != 142; ++o)
            for (unsigned h = 0; h != 4; ++h)
                wait_case(carriers[h] | 61, carriers[h] | pids[p],
                    carriers[(h + 1u) & 3u] | options[o], seed++, 1);
    case_group = "sequenced-rng";
    for (unsigned i = 0; i != 256; ++i) {
        uint64_t pid = random_word(), options64 = random_word();
        if ((i & 3u) == 0) options64 = (options64 & UINT64_C(0xffffffff00000000)) | (options64 & 1);
        if ((i & 3u) == 1) options64 = (options64 & UINT64_C(0xffffffff00000000)) | (options64 & UINT64_C(0xe000000b));
        if ((i & 3u) == 3) options64 |= 4;
        wait_case(carriers[i & 3u] | 61, pid, options64, seed++, 1);
    }
    case_group = "same-context-reuse";
    static const uint32_t reuse_pid[8] = {UINT32_MAX,1,UINT32_C(0x80000000),0,
        2,UINT32_C(0xfffffffe),UINT32_C(0x7fffffff),UINT32_MAX};
    static const uint32_t reuse_options[8] = {0,1,0,1,4,2,UINT32_C(0xe000000b),0};
    reset(9000);
    for (unsigned i = 0; i != 64; ++i)
        wait_case(carriers[i & 3u] | 61,
            carriers[(i + 2u) & 3u] | reuse_pid[i & 7u],
            carriers[(i + 3u) & 3u] | reuse_options[i & 7u], seed++, 0);
}
static void identity_corpus(void)
{
    static const uint32_t numbers[7] = {39,186,110,102,104,107,108};
    static const uint64_t high[4] = {0,UINT64_C(0x0000000100000000),
        UINT64_C(0x89abcdef00000000),UINT64_C(0xffffffff00000000)};
    case_group = "original-identity";
    for (unsigned n = 0; n != 7; ++n) for (unsigned h = 0; h != 4; ++h) {
        reset(10000 + n * 4 + h);
        make_frame(high[h] | numbers[n], UINT64_MAX, UINT64_MAX, h);
        snapshot(); capture_expected(); publish_expected(n < 2 ? 1 : 0);
        enter(RAW, USER, CONTEXT, 0); ++identity_entries;
    }
}
static void refusal_corpus(void)
{
    case_group = "logical-shapes";
    for (unsigned root = 0; root != 3; ++root) for (unsigned direction = 0; direction != 2; ++direction) {
        reset(11000 + root * 2 + direction); make_frame(61,1,0,direction); snapshot();
        size_t sizes[3] = {RAW,USER,CONTEXT};
        sizes[root] = direction ? sizes[root] + 1 : sizes[root] - 1;
        enter(sizes[0],sizes[1],sizes[2],1); ++shape_entries;
    }
    case_group = "original-inactive-record";
    static const uint64_t bad[3] = {1,2,UINT64_MAX};
    for (unsigned word = 0; word != 4; ++word) for (unsigned b = 0; b != 3; ++b) {
        reset(12000 + word * 3 + b); make_frame(61,1,0,b);
        put64(context() + PROCESS_AT + word * 8u,bad[b]); snapshot();
        enter(RAW,USER,CONTEXT,17); ++stopped_entries;
    }
    case_group = "original-capture-admission";
    static const uint64_t codes[10] = {3,3,4,4,4,4,5,5,6,6};
    for (unsigned i = 0; i != 10; ++i) {
        reset(13000 + i); make_frame(61,1,0,i);
        switch (i) {
        case 0: put64(raw()+128,0); break;
        case 1: put64(raw()+152,0); break;
        case 2: put64(raw()+120,0); put64(raw()+96,0); break;
        case 3: put64(raw()+120,UINT64_C(1)<<47); put64(raw()+96,UINT64_C(1)<<47); break;
        case 4: put64(raw()+144,0); break;
        case 5: put64(raw()+144,UINT64_C(1)<<47); break;
        case 6: put64(raw()+136,2); put64(raw()+32,2); break;
        case 7: put64(raw()+136,(UINT64_C(1)<<63)|0x202); put64(raw()+32,(UINT64_C(1)<<63)|0x202); break;
        case 8: put64(raw()+96,UINT64_C(0x40000181)); break;
        case 9: put64(raw()+32,0x203); break;
        default: fail("frame corpus index");
        }
        snapshot(); memset(econtext()+ADAPTER_AT,0,16);
        enter(RAW,USER,CONTEXT,codes[i]); ++frame_entries;
    }
}
uint32_t native_vfs_open_packet(const void *a, size_t an, const void *b, size_t bn, void *c, size_t cn)
{
    (void)a;(void)an;(void)b;(void)bn;(void)c;(void)cn;
    ++imports_reached[0]; return 1;
}
uint32_t native_vfs_user_stage_in(const void *a, size_t an, void *b, size_t bn)
{
    (void)a;(void)an;(void)b;(void)bn; ++imports_reached[1]; return 1;
}
uint64_t native_linux_vfs_dispatch(void *a, size_t an, void *b, size_t bn, void *c, size_t cn)
{
    (void)a;(void)an;(void)b;(void)bn;(void)c;(void)cn;
    ++imports_reached[2]; return UINT64_C(18446744073709551611);
}
uint32_t native_vfs_user_stage_out(const void *a, size_t an, void *b, size_t bn)
{
    (void)a;(void)an;(void)b;(void)bn; ++imports_reached[3]; return 1;
}
int main(void)
{
    wait_corpus(); identity_corpus(); refusal_corpus();
    need(entries == 6056 && wait_entries == 6000 && identity_entries == 28
        && shape_entries == 6 && stopped_entries == 12 && frame_entries == 10, "final entry counts");
    need(reference_calls == 6000 && root_checks == 18168 && root_bytes == UINT64_C(109413752), "full comparison counts");
    need(echild_entries + einval_entries + esrch_entries + scope_entries == 6000, "result partition");
    printf("PASS wait4 nochild bridge candidate\n");
    printf("entries=%" PRIu64 " wait=%" PRIu64 " identity=%" PRIu64
        " shape=%" PRIu64 " stopped=%" PRIu64 " frame=%" PRIu64 "\n",
        entries,wait_entries,identity_entries,shape_entries,stopped_entries,frame_entries);
    printf("reference=%" PRIu64 " full_rax=%" PRIu64 " root_checks=%" PRIu64
        " root_bytes=%" PRIu64 " external_calls=0\n",
        reference_calls,entries,root_checks,root_bytes);
    printf("echild=%" PRIu64 " einval=%" PRIu64 " esrch=%" PRIu64
        " scope_enosys=%" PRIu64 " empty_wait_model=%" PRIu64 " copyouts=0\n",
        echild_entries,einval_entries,esrch_entries,scope_entries,pinned_empty_wait_calls);
    printf("rng=%016" PRIx64 " fingerprint=%016" PRIx64 "\n",rng_state,fingerprint);
    return 0;
}
