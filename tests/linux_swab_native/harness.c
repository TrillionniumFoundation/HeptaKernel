/* SPDX-License-Identifier: GPL-2.0-only */
/* Finite x86-64 LP64 scalar ABI observations. Every case is emitted. */
#include <stdint.h>
#include <inttypes.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>

_Static_assert(CHAR_BIT == 8 && sizeof(unsigned int) == 4, "Linux u32");
_Static_assert(sizeof(unsigned long) == 8 && sizeof(unsigned long long) == 8, "LP64");
_Static_assert(UINT_MAX == UINT32_MAX && ULLONG_MAX == UINT64_MAX, "complete widths");
#if !defined(__x86_64__) || defined(__ILP32__)
#error This campaign is x86-64 LP64 only.
#endif

extern unsigned int __swab32(unsigned int);
extern unsigned long long __swab64(unsigned long long);
extern unsigned int reference_swab32_constant(unsigned int);
extern unsigned long long reference_swab64_constant(unsigned long long);
extern unsigned int reference_swab32_generic(unsigned int);
extern unsigned long long reference_swab64_generic(unsigned long long);
extern unsigned int reference_swab32_builtin(unsigned int);
extern unsigned long long reference_swab64_builtin(unsigned long long);
extern unsigned int reference_swab32_split(unsigned int);
extern unsigned long long reference_swab64_split(unsigned long long);
extern unsigned int reference_swab32_arch(unsigned int);
extern unsigned long long reference_swab64_arch(unsigned long long);

static uint64_t sequence = UINT64_C(0x58c8180c0ffee123);
static uint64_t next_word(void)
{
    sequence = sequence * UINT64_C(6364136223846793005) + UINT64_C(1442695040888963407);
    return sequence;
}
static const uint64_t edges[16] = {
    0,1,2,UINT64_C(0xff),UINT64_C(0x100),UINT64_C(0xffff),
    UINT64_C(0x10000),UINT64_C(0x00ffffff),UINT64_C(0x01000000),
    UINT64_MAX,UINT64_C(0x8000000000000000),UINT64_C(0x7fffffffffffffff),
    UINT64_C(0xaaaaaaaaaaaaaaaa),UINT64_C(0x5555555555555555),
    UINT64_C(0x0123456789abcdef),UINT64_C(0xfedcba9876543210)
};

/* Independent iterative byte construction, not the HIA's masked shift tree. */
static uint64_t oracle(uint64_t x, unsigned int bits)
{
    uint64_t out = 0;
    if (bits != 32 && bits != 64) abort();
    for (unsigned int i = 0; i < bits / 8; ++i) {
        out = (out << 8) | (x & UINT64_C(255));
        x >>= 8;
    }
    if (x != 0) abort();
    return out;
}
static uint64_t count = 0;
static uint64_t regular[2] = {0,0}, negative[2] = {0,0};
static uint64_t checksum = UINT64_C(0xcbf29ce484222325);

static void check(unsigned int bits, uint64_t x, const char *fault, uint64_t mutant)
{
    uint64_t actual, reference_values[5], wanted;
    unsigned int slot;
    if (bits == 32) {
        unsigned int a = (unsigned int)x;
        if (x > UINT32_MAX) abort();
        slot = 0;
        actual = __swab32(a);
        reference_values[0] = reference_swab32_constant(a);
        reference_values[1] = reference_swab32_generic(a);
        reference_values[2] = reference_swab32_builtin(a);
        reference_values[3] = reference_swab32_split(a);
        reference_values[4] = reference_swab32_arch(a);
    } else if (bits == 64) {
        unsigned long long a = (unsigned long long)x;
        slot = 1;
        actual = __swab64(a);
        reference_values[0] = reference_swab64_constant(a);
        reference_values[1] = reference_swab64_generic(a);
        reference_values[2] = reference_swab64_builtin(a);
        reference_values[3] = reference_swab64_split(a);
        reference_values[4] = reference_swab64_arch(a);
    } else {
        abort();
    }
    wanted = oracle(x, bits);
    if (actual != wanted || (fault && mutant == wanted)) {
        fprintf(stderr, "SWAB mismatch bits=%u index=%" PRIu64 " x=%016" PRIx64 "\n",
                bits, count + 1, x);
        exit(70);
    }
    for (unsigned int i = 0; i < 5; ++i) {
        if (reference_values[i] != wanted) {
            fprintf(stderr, "Linux branch mismatch bits=%u branch=%u index=%" PRIu64 "\n",
                    bits, i, count + 1);
            exit(71);
        }
    }
    ++count;
    if (fault) ++negative[slot]; else ++regular[slot];
    checksum = (checksum ^ bits) * UINT64_C(1099511628211);
    checksum = (checksum ^ x) * UINT64_C(1099511628211);
    checksum = (checksum ^ actual) * UINT64_C(1099511628211);
    printf("{\"kind\":\"%s\",\"bits\":%u,\"index\":%" PRIu64
           ",\"x\":\"%016" PRIx64 "\",\"hia\":\"%016" PRIx64
           "\",\"oracle\":\"%016" PRIx64 "\",\"linux\":[",
           fault ? "negative" : "case", bits, count, x, actual, wanted);
    for (unsigned int i = 0; i < 5; ++i)
        printf("%s\"%016" PRIx64 "\"", i ? "," : "", reference_values[i]);
    if (fault)
        printf("],\"fault\":\"%s\",\"mutant\":\"%016" PRIx64 "\"}\n", fault, mutant);
    else
        puts("],\"fault\":null,\"mutant\":null}");
    if (ferror(stdout)) exit(74);
}

int main(void)
{
    for (unsigned int bits = 32; bits <= 64; bits += 32) {
        uint64_t mask = bits == 32 ? UINT32_MAX : UINT64_MAX;
        for (unsigned int i = 0; i < 16; ++i)
            check(bits, edges[i] & mask, NULL, 0);
        for (unsigned int bit = 0; bit < bits; ++bit) {
            uint64_t one = UINT64_C(1) << bit;
            check(bits, one, NULL, 0);
            check(bits, mask ^ one, NULL, 0);
        }
        for (unsigned int position = 0; position < bits / 8; ++position)
            for (unsigned int byte = 0; byte < 256; ++byte)
                check(bits, (uint64_t)byte << (8 * position), NULL, 0);
        for (unsigned int i = 0; i < 128; ++i)
            check(bits, next_word() & mask, NULL, 0);
        check(bits, 1, "identity", 1);
        if (bits == 32)
            check(bits, UINT64_C(0x01234567), "half_rotation", UINT64_C(0x45670123));
        else
            check(bits, UINT64_C(0x0123456789abcdef), "half_rotation", UINT64_C(0x89abcdef01234567));
    }
    if (regular[0] != 1232 || regular[1] != 2320 || negative[0] != 2 || negative[1] != 2
            || count != 3556) abort();
    printf("{\"schema\":\"heptakernel.linux-swab-native-abi.v1\",\"status\":\"NATIVE_ABI_PASS\","
           "\"data_model\":\"LP64\",\"regular32\":1232,\"regular64\":2320,"
           "\"negative32\":2,\"negative64\":2,\"hia_calls\":3556,\"reference_calls\":17780,"
           "\"checksum_hex\":\"%016" PRIx64 "\","
           "\"ILP32_native_ABI_qualified\":false,\"kernel_runtime_qualified\":false}\n", checksum);
    if (fflush(stdout) != 0 || ferror(stdout)) return 74;
    return 0;
}
