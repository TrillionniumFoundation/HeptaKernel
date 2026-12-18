#define _GNU_SOURCE
#include <stdint.h>
#include <stddef.h>
#include <inttypes.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
#include "linux_jhash_reference.h"

_Static_assert(sizeof(size_t) == 8 && sizeof(void *) == 8 && sizeof(unsigned long) == 8,
               "x86-64 LP64 borrowed byte extent");
_Static_assert(CHAR_BIT == 8, "eight-bit bytes");
_Static_assert(sizeof(uint32_t) == 4 && sizeof(uint64_t) == 8, "exact integer widths");
_Static_assert(__builtin_types_compatible_p(uint32_t, u32), "typed original Linux reference array");

/* HIA readbuf lowers to two machine words. This is not the original Linux C ABI. */
extern uint64_t native_linux_jhash_checked(const unsigned char *, size_t, uint32_t, uint32_t);
enum { PAGE = 4096, CAPACITY = 8192, MAX_BYTES = 4095 };
static const uint32_t lengths[] = {UINT32_C(0x0), UINT32_C(0x1), UINT32_C(0x2), UINT32_C(0x3), UINT32_C(0x4), UINT32_C(0x5), UINT32_C(0x6), UINT32_C(0x7), UINT32_C(0x8), UINT32_C(0x9), UINT32_C(0xa), UINT32_C(0xb), UINT32_C(0xc), UINT32_C(0xd), UINT32_C(0xe), UINT32_C(0xf), UINT32_C(0x10), UINT32_C(0x11), UINT32_C(0x12), UINT32_C(0x13), UINT32_C(0x14), UINT32_C(0x15), UINT32_C(0x16), UINT32_C(0x17), UINT32_C(0x18), UINT32_C(0x19), UINT32_C(0x1a), UINT32_C(0x1b), UINT32_C(0x1c), UINT32_C(0x1d), UINT32_C(0x1e), UINT32_C(0x1f), UINT32_C(0x20), UINT32_C(0x21), UINT32_C(0x22), UINT32_C(0x23), UINT32_C(0x24), UINT32_C(0x25), UINT32_C(0x2f), UINT32_C(0x30), UINT32_C(0x31), UINT32_C(0x3b), UINT32_C(0x3c), UINT32_C(0x3d), UINT32_C(0x3f), UINT32_C(0x40), UINT32_C(0x41), UINT32_C(0x5f), UINT32_C(0x60), UINT32_C(0x61), UINT32_C(0x7f), UINT32_C(0x80), UINT32_C(0x81), UINT32_C(0xbf), UINT32_C(0xc0), UINT32_C(0xc1), UINT32_C(0xff), UINT32_C(0x100), UINT32_C(0x101), UINT32_C(0x17f), UINT32_C(0x180), UINT32_C(0x181), UINT32_C(0x1ff), UINT32_C(0x200), UINT32_C(0x201), UINT32_C(0x3ff), UINT32_C(0x400), UINT32_C(0x401), UINT32_C(0x7ff), UINT32_C(0x800), UINT32_C(0x801), UINT32_C(0xfff)};
static const uint32_t seeds[] = {UINT32_C(0x0), UINT32_C(0x1), UINT32_C(0xffffffff), UINT32_C(0x80000000), UINT32_C(0xdeadbeef), UINT32_C(0x1234567), UINT32_C(0x21524110), UINT32_C(0x21524111)};
static const uint32_t huge_lengths[] = {UINT32_C(0x3fffffff), UINT32_C(0x40000000), UINT32_C(0x40000001), UINT32_C(0x7fffffff), UINT32_C(0x80000000), UINT32_C(0x80000001), UINT32_C(0xfffffffe), UINT32_C(0xffffffff)};
static const size_t huge_extents[] = {0, 1, 3, 4, 17, 63, 128};
static const uint32_t ffi_short_lengths[] = {UINT32_C(0x2), UINT32_C(0xc), UINT32_C(0xd), UINT32_C(0x40000000), UINT32_C(0x80000000), UINT32_C(0xffffffff)};
static unsigned char *mapping, *source_bytes;
static unsigned char snapshot[CAPACITY];
static uint64_t fingerprint = UINT64_C(14695981039346656037);
static uint64_t hia_returns, linux_calls, oracle_calls, compared_bytes, negative_checks;
static uint64_t ordinary_returns, short_returns, huge_short_returns, ffi_zero_returns, ffi_short_returns;

static void need(int ok, const char *message)
{
    if (!ok) { fprintf(stderr, "jhash fixture failure: %s\n", message); exit(1); }
}

static uint64_t feed(uint64_t state, uint64_t value, unsigned width)
{
    for (unsigned i = 0; i < width; ++i) {
        state = (state ^ (value & UINT64_C(255))) * UINT64_C(1099511628211);
        value >>= 8;
    }
    return state;
}

static void record(uint64_t value)
{
    fingerprint = feed(fingerprint, value, 8);
    ++hia_returns;
}

/* Independent bit-level arithmetic: ripple carry, ripple borrow and a bit permutation.
 * These helpers do not call rol32, the Linux macros, or the HIA implementation. */
static uint32_t bit_add(uint32_t a, uint32_t b)
{
    uint32_t out = 0, carry = 0;
    for (unsigned i = 0; i < 32; ++i) {
        uint32_t x = (a >> i) & 1U, y = (b >> i) & 1U;
        uint32_t sum = x ^ y ^ carry;
        carry = (x & y) | ((x ^ y) & carry);
        out |= sum << i;
    }
    return out;
}

static uint32_t bit_sub(uint32_t a, uint32_t b)
{
    uint32_t out = 0, borrow = 0;
    for (unsigned i = 0; i < 32; ++i) {
        uint32_t x = (a >> i) & 1U, y = (b >> i) & 1U;
        uint32_t difference = x ^ y ^ borrow;
        borrow = ((x ^ 1U) & (y | borrow)) | (y & borrow);
        out |= difference << i;
    }
    return out;
}

static uint32_t bit_xor(uint32_t a, uint32_t b)
{
    uint32_t out = 0;
    for (unsigned i = 0; i < 32; ++i)
        out |= (((a >> i) & 1U) ^ ((b >> i) & 1U)) << i;
    return out;
}

static uint32_t bit_rotate(uint32_t x, unsigned count)
{
    uint32_t out = 0;
    for (unsigned i = 0; i < 32; ++i)
        out |= ((x >> i) & 1U) << ((i + count) & 31U);
    return out;
}

static void bit_mix(uint32_t *ap, uint32_t *bp, uint32_t *cp)
{
    uint32_t a = *ap, b = *bp, c = *cp;
    a = bit_xor(bit_sub(a, c), bit_rotate(c, 4));  c = bit_add(c, b);
    b = bit_xor(bit_sub(b, a), bit_rotate(a, 6));  a = bit_add(a, c);
    c = bit_xor(bit_sub(c, b), bit_rotate(b, 8));  b = bit_add(b, a);
    a = bit_xor(bit_sub(a, c), bit_rotate(c, 16)); c = bit_add(c, b);
    b = bit_xor(bit_sub(b, a), bit_rotate(a, 19)); a = bit_add(a, c);
    c = bit_xor(bit_sub(c, b), bit_rotate(b, 4));  b = bit_add(b, a);
    *ap = a; *bp = b; *cp = c;
}

static uint32_t bit_final(uint32_t a, uint32_t b, uint32_t c)
{
    c = bit_sub(bit_xor(c, b), bit_rotate(b, 14));
    a = bit_sub(bit_xor(a, c), bit_rotate(c, 11));
    b = bit_sub(bit_xor(b, a), bit_rotate(a, 25));
    c = bit_sub(bit_xor(c, b), bit_rotate(b, 16));
    a = bit_sub(bit_xor(a, c), bit_rotate(c, 4));
    b = bit_sub(bit_xor(b, a), bit_rotate(a, 14));
    c = bit_sub(bit_xor(c, b), bit_rotate(b, 24));
    return c;
}

static uint32_t bit_word(const unsigned char *bytes, uint32_t at)
{
    uint32_t out = 0;
    for (unsigned bit = 0; bit < 32; ++bit)
        out |= (uint32_t)((bytes[at + bit / 8] >> (bit % 8)) & 1U) << bit;
    return out;
}

static uint32_t bit_oracle(const unsigned char *bytes, uint32_t n, uint32_t seed)
{
    ++oracle_calls;
    uint32_t state = bit_add(bit_add(UINT32_C(0xdeadbeef), n), seed);
    uint32_t a = state, b = state, c = state, at = 0;
    if (n == 0) return c;
    const uint32_t groups = (n - 1U) / 12U;
    for (uint32_t group = 0; group < groups; ++group) {
        a = bit_add(a, bit_word(bytes, at));
        b = bit_add(b, bit_word(bytes, at + 4U));
        c = bit_add(c, bit_word(bytes, at + 8U));
        bit_mix(&a, &b, &c);
        at += 12U;
    }
    uint32_t tail[3] = {0, 0, 0};
    for (uint32_t i = 0; i < n - at; ++i)
        for (unsigned bit = 0; bit < 8; ++bit)
            tail[i / 4] |= (uint32_t)((bytes[at + i] >> bit) & 1U) << (8U * (i % 4U) + bit);
    a = bit_add(a, tail[0]); b = bit_add(b, tail[1]); c = bit_add(c, tail[2]);
    return bit_final(a, b, c);
}

static uint32_t linux_reference(const unsigned char *bytes, uint32_t n, uint32_t seed)
{
    ++linux_calls;
    return jhash(bytes, n, seed);
}

static unsigned char byte_at(unsigned pattern, uint32_t i, uint32_t n, uint32_t seed)
{
    switch (pattern) {
    case 0: return 0;
    case 1: return 255;
    case 2: return (unsigned char)i;
    case 3: return (i & 1U) ? 0x55 : 0xaa;
    case 4: return (unsigned char)(UINT32_C(1) << (i & 7U));
    case 5: return (unsigned char)((UINT32_C(0xdeadbeef) ^ ((i + 1U) * UINT32_C(0x9e3779b9))) >> ((i & 3U) * 8U));
    default: {
        uint32_t x = seed ^ ((n + 1U) * UINT32_C(0x9e3779b9)) ^ ((i + 1U) * UINT32_C(0x85ebca6b));
        x ^= x << 13; x ^= x >> 17; x ^= x << 5;
        return (unsigned char)x;
    }
    }
}

static void negative_pair(uint32_t correct, uint32_t wrong, uint32_t want_correct, uint32_t want_wrong)
{
    need(correct == want_correct && wrong == want_wrong && correct != wrong,
         "a frozen arithmetic negative control did not distinguish its error");
    ++negative_checks;
}

static void check_negative_controls(void)
{
    uint32_t a = JHASH_INITVAL, b = a, c = a;
    __jhash_final(a, b, c);
    negative_pair(linux_reference(NULL, 0, 0), c, UINT32_C(3735928559), UINT32_C(834184464));

    /* The original Linux reader receives independently aligned, typed backing. */
    const uint32_t twelve_words[3] = {UINT32_C(0x03020100), UINT32_C(0x07060504), UINT32_C(0x0b0a0908)};
    const unsigned char *twelve = (const unsigned char *)twelve_words;
    a = b = c = JHASH_INITVAL + 12U;
    a += twelve_words[0]; b += twelve_words[1]; c += twelve_words[2];
    __jhash_mix(a, b, c);
    negative_pair(linux_reference(twelve, 12, 0), c, UINT32_C(1581950355), UINT32_C(2787917259));

    const uint32_t thirteen_words[4] = {UINT32_C(0x01020304), UINT32_C(0xa1b2c3d4), UINT32_C(0x10203040), UINT32_C(1)};
    const unsigned char *thirteen = (const unsigned char *)thirteen_words;
    const uint32_t seed = UINT32_C(0x13579bdf);
    uint32_t good = linux_reference(thirteen, 13, seed);
    negative_pair(good, linux_reference(thirteen, 13, seed + 39U), UINT32_C(1721719342), UINT32_C(3237500106));
    negative_pair(good, linux_reference(thirteen, 13, 0), UINT32_C(1721719342), UINT32_C(2117177166));
    uint32_t opposite[4];
    for (unsigned i = 0; i < 3; ++i) {
        uint32_t x = thirteen_words[i];
        opposite[i] = (x << 24) | ((x & UINT32_C(0xff00)) << 8) |
                      ((x >> 8) & UINT32_C(0xff00)) | (x >> 24);
    }
    opposite[3] = thirteen_words[3];
    negative_pair(good, linux_reference((const unsigned char *)opposite, 13, seed),
                  UINT32_C(1721719342), UINT32_C(2343044252));
    /* Without the one-byte final, c remains the initialized state. */
    negative_pair(linux_reference(thirteen, 1, seed), JHASH_INITVAL + 1U + seed,
                  UINT32_C(3303550782), UINT32_C(4060437199));

    uint64_t good_zero = linux_reference(NULL, 0, UINT32_C(0x21524111));
    uint64_t bad_high_half = good_zero | (UINT64_C(1) << 32);
    need(good_zero == 0 && bad_high_half != good_zero &&
         (uint32_t)bad_high_half == (uint32_t)good_zero, "full-u64 return comparison control");
    ++negative_checks;

    uint32_t count = 13, available = 3;
    uint64_t true_extent = count;
    uint32_t wrong_extent = count >> 2;
    need(true_extent == 13 && true_extent > available &&
         wrong_extent == 3 && wrong_extent <= available, "byte length is not a word-count extent");
    ++negative_checks;
    need(negative_checks == 8 && linux_calls == 8, "negative-control accounting");
}

/* All calls here have real readable backing for their claimed finite extent.
 * Extra capacity is filled and compared in full; end layout puts the view at a guard. */
static void guarded_call(const unsigned char *bytes, uint32_t n, uint32_t seed,
                         size_t extent, unsigned layout, uint64_t want, const char *phase)
{
    need(extent <= CAPACITY - 32 && layout < 3, "finite backed view geometry");
    need(mprotect(source_bytes, CAPACITY, PROT_READ | PROT_WRITE) == 0, "write preparation");
    memset(source_bytes, 0xa5, CAPACITY);
    unsigned char *view = layout == 0 ? source_bytes :
                          layout == 1 ? source_bytes + 13 :
                          extent == 0 ? source_bytes : source_bytes + CAPACITY - extent;
    if (bytes != NULL) {
        uint64_t required = (uint64_t)n;
        size_t copy = required < extent ? (size_t)required : extent;
        memcpy(view, bytes, copy);
    }
    memcpy(snapshot, source_bytes, CAPACITY);
    need(mprotect(source_bytes, CAPACITY, PROT_READ) == 0, "read-only input");
    uint64_t got = native_linux_jhash_checked(view, extent, n, seed);
    need(mprotect(source_bytes, CAPACITY, PROT_READ | PROT_WRITE) == 0, "source comparison permission");
    if (got != want) {
        fprintf(stderr, "jhash mismatch %s n=%" PRIu32 " seed=%08" PRIx32
                " extent=%zu layout=%u got=%016" PRIx64 " want=%016" PRIx64 "\n",
                phase, n, seed, extent, layout, got, want);
        exit(1);
    }
    need(memcmp(snapshot, source_bytes, CAPACITY) == 0, "entire input capacity changed");
    compared_bytes += CAPACITY;
    record(got);
}

/* These are deliberately separate raw FFI no-access probes. Their inaccessible
 * pointer/claimed extent is outside the valid readbuf domain. No C reference
 * receives these pointers and they are not reported as legal-view tests. */
static void ffi_no_backing_call(const unsigned char *guard, size_t claimed,
                               uint32_t n, uint32_t seed, uint64_t want)
{
    uint64_t got = native_linux_jhash_checked(guard, claimed, n, seed);
    need(got == want, "FFI no-backing branch returned a different full u64");
    record(got);
}

int main(void)
{
    need(sysconf(_SC_PAGESIZE) == PAGE, "fixed 4096-byte page geometry");
    uint32_t endian_word = UINT32_C(0x04030201);
    unsigned char endian_bytes[4];
    memcpy(endian_bytes, &endian_word, 4);
    need(endian_bytes[0] == 1 && endian_bytes[1] == 2 && endian_bytes[2] == 3 && endian_bytes[3] == 4,
         "x86-64 little-endian byte adapter");
    _Static_assert(sizeof(lengths) / sizeof(lengths[0]) == 72, "frozen length partition");
    _Static_assert(sizeof(seeds) / sizeof(seeds[0]) == 8, "frozen seeds");
    check_negative_controls();
    mapping = mmap(NULL, CAPACITY + 2 * PAGE, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    need(mapping != MAP_FAILED, "guard mapping");
    source_bytes = mapping + PAGE;

    uint32_t aligned_backing[(MAX_BYTES + 3) / 4];
    unsigned char *bytes = (unsigned char *)aligned_backing;
    uint32_t vector_id = 0;
    uint64_t reference_bytes = 0;
    for (size_t li = 0; li < sizeof(lengths) / sizeof(lengths[0]); ++li)
        for (size_t si = 0; si < sizeof(seeds) / sizeof(seeds[0]); ++si)
            for (unsigned pattern = 0; pattern < 7; ++pattern) {
                uint32_t n = lengths[li], seed = seeds[si];
                need(n <= MAX_BYTES, "finite aligned byte reference backing");
                memset(aligned_backing, 0, sizeof(aligned_backing));
                uint64_t input_fingerprint = UINT64_C(14695981039346656037);
                for (uint32_t i = 0; i < n; ++i) {
                    bytes[i] = byte_at(pattern, i, n, seed);
                    input_fingerprint = feed(input_fingerprint, bytes[i], 1);
                }
                uint32_t expected = linux_reference(bytes, n, seed);
                need(bit_oracle(bytes, n, seed) == expected, "independent bit oracle disagrees with Linux");
                reference_bytes += n;
                size_t required = (size_t)n;
                for (unsigned layout = 0; layout < 3; ++layout)
                    for (unsigned extra = 0; extra < 2; ++extra) {
                        guarded_call(bytes, n, seed, required + (extra ? 17 : 0), layout,
                                     (uint64_t)expected, "ordinary");
                        ++ordinary_returns;
                    }
                if (n != 0)
                    for (unsigned layout = 0; layout < 3; ++layout)
                        for (unsigned cut = 0; cut < 3; ++cut) {
                            size_t extent = cut == 0 ? 0 : cut == 1 ? required - 1 : required / 2;
                            guarded_call(bytes, n, seed, extent, layout, UINT64_C(1) << 32, "short");
                            ++short_returns;
                        }
                printf("CASE %04" PRIu32 " %" PRIu32 " %08" PRIx32 " %u %08" PRIx32 " %016" PRIx64 "\n",
                       vector_id, n, seed, pattern, expected, input_fingerprint);
                ++vector_id;
            }

    for (size_t ni = 0; ni < sizeof(huge_lengths) / sizeof(huge_lengths[0]); ++ni)
        for (unsigned si = 0; si < 2; ++si)
            for (unsigned layout = 0; layout < 3; ++layout)
                for (size_t ei = 0; ei < sizeof(huge_extents) / sizeof(huge_extents[0]); ++ei) {
                    uint32_t n = huge_lengths[ni], seed = si == 0 ? 0 : UINT32_MAX;
                    need((uint64_t)huge_extents[ei] < (uint64_t)n, "huge length must be short");
                    guarded_call(NULL, n, seed, huge_extents[ei], layout, UINT64_C(1) << 32, "huge-short");
                    ++huge_short_returns;
                }

    const size_t zero_claimed[] = {0, 1, SIZE_MAX};
    for (size_t si = 0; si < sizeof(seeds) / sizeof(seeds[0]); ++si)
        for (size_t ei = 0; ei < sizeof(zero_claimed) / sizeof(zero_claimed[0]); ++ei) {
            uint32_t expected = UINT32_C(0xdeadbeef) + seeds[si];
            const unsigned char *guard = (ei & 1U) ? mapping : mapping + PAGE + CAPACITY;
            ffi_no_backing_call(guard, zero_claimed[ei], 0, seeds[si], (uint64_t)expected);
            ++ffi_zero_returns;
        }
    for (size_t ni = 0; ni < sizeof(ffi_short_lengths) / sizeof(ffi_short_lengths[0]); ++ni)
        for (unsigned si = 0; si < 2; ++si)
            for (size_t extent = 0; extent < 2; ++extent) {
                const unsigned char *guard = extent == 0 ? mapping : mapping + PAGE + CAPACITY;
                need((uint64_t)extent < (uint64_t)ffi_short_lengths[ni], "FFI short probe is actually short");
                ffi_no_backing_call(guard, extent, ffi_short_lengths[ni],
                                   si == 0 ? 0 : UINT32_MAX, UINT64_C(1) << 32);
                ++ffi_short_returns;
            }

    need(vector_id == 4032 && ordinary_returns == 24192 && short_returns == 35784 &&
         huge_short_returns == 336 && ffi_zero_returns == 24 && ffi_short_returns == 24 &&
         hia_returns == 60360 && linux_calls == 4040 && oracle_calls == 4032 &&
         reference_bytes == 1077104 && compared_bytes == UINT64_C(494075904) &&
         fingerprint == UINT64_C(0x299bdae3f639413c), "frozen full campaign counters and fingerprint");
    need(munmap(mapping, CAPACITY + 2 * PAGE) == 0, "unmap complete guarded source");

    printf("{\"schema\":\"heptakernel.linux-jhash-checked-native.v1\","
           "\"status\":\"NATIVE_REFERENCE_ORACLE_PASS\",\"vectors\":%" PRIu32 ","
           "\"ordinary_returns\":%" PRIu64 ",\"short_returns\":%" PRIu64 ","
           "\"huge_short_returns\":%" PRIu64 ",\"ffi_zero_returns\":%" PRIu64 ","
           "\"ffi_short_returns\":%" PRIu64 ",\"HIA_returns\":%" PRIu64 ","
           "\"Linux_reference_calls\":%" PRIu64 ",\"bit_oracle_checks\":%" PRIu64 ","
           "\"negative_controls\":%" PRIu64 ",\"reference_bytes\":%" PRIu64 ","
           "\"source_bytes_compared\":%" PRIu64 ",\"source_capacity\":8192,"
           "\"page_size\":4096,\"fingerprint\":\"%016" PRIx64 "\"}\n",
           vector_id, ordinary_returns, short_returns, huge_short_returns,
           ffi_zero_returns, ffi_short_returns, hia_returns, linux_calls,
           oracle_calls, negative_checks, reference_bytes, compared_bytes, fingerprint);
    return 0;
}
