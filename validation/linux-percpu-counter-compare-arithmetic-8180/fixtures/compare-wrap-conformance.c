/* SPDX-License-Identifier: GPL-2.0 */
/*
 * SOURCE-ONLY compiler-conformance input; not built or executed.
 * The abs/__abs_choose_expr macro below is copied byte-for-byte from Linux
 * gregkh/linux@7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/math.h
 * blob 1e8fb3efbc8ce9099e11f43db6ff3088f1570e46.
 * This ordinary standalone fixture calls no kernel, HIA, provider, or guest.
 * It is meaningful only after a separately authorized exact compiler/flags
 * qualification supplies wrapping signed subtraction AND unary negation.
 * It cannot establish live counter/cpu capture, locking, or a real raw sum.
 */
#include <limits.h>
#include <stdint.h>
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

_Static_assert(CHAR_BIT == 8, "fixed octets");
_Static_assert(sizeof(long long) == 8 && sizeof(unsigned long long) == 8,
               "signed/unsigned64 profile");
_Static_assert(LLONG_MAX == 9223372036854775807LL &&
               LLONG_MIN == (-9223372036854775807LL - 1LL),
               "two's complement signed64 range");
_Static_assert(sizeof(int) == 4 && sizeof(unsigned int) == 4 &&
               INT_MAX == 2147483647 && INT_MIN == (-2147483647 - 1) &&
               UINT_MAX == 4294967295U, "signed/unsigned32 equal-rank profile");
_Static_assert(sizeof(uint64_t) == 8 && sizeof(uint32_t) == 4, "exact wire types");
_Static_assert(__builtin_types_compatible_p(int32_t, int) &&
               __builtin_types_compatible_p(uint32_t, unsigned int),
               "C multiplication must use the original int/unsigned-int ranks");
#ifdef abs
#undef abs
#endif
#define abs(x)	__abs_choose_expr(x, long long,				\
		__abs_choose_expr(x, long,				\
		__abs_choose_expr(x, int,				\
		__abs_choose_expr(x, short,				\
		__abs_choose_expr(x, char,				\
		__builtin_choose_expr(					\
			__builtin_types_compatible_p(typeof(x), char),	\
			(char)({ signed char __x = (x); __x<0?-__x:__x; }), \
			((void)0)))))))

#define __abs_choose_expr(x, type, other) __builtin_choose_expr(	\
	__builtin_types_compatible_p(typeof(x),   signed type) ||	\
	__builtin_types_compatible_p(typeof(x), unsigned type),		\
	({ signed type __x = (x); __x < 0 ? -__x : __x; }), other)


#define SIGN64 UINT64_C(0x8000000000000000)
#define NEGONE UINT64_C(0xffffffffffffffff)

struct result {
    uint64_t delta, magnitude, product, route, result, exact, composed;
};

struct input_case {
    const char *name;
    uint64_t count, rhs, batch_word, cpu_word, precise;
    uint64_t expected_route, expected_result, expected_composed;
};

static long long signed64_bits(uint64_t value)
{
    long long out;
    memcpy(&out, &value, sizeof(out));
    return out;
}

static int signed32_bits(uint32_t value)
{
    int out;
    memcpy(&out, &value, sizeof(out));
    return out;
}

static uint64_t result_bits(int value)
{
    return (uint64_t)(long long)value;
}

static __attribute__((noinline)) int c_exact(long long count, long long rhs)
{
    if (count > rhs)
        return 1;
    else if (count < rhs)
        return -1;
    else
        return 0;
}

/* The signed subtraction and original Linux abs macro are intentionally
 * present here. No hand-written unsigned workaround replaces the C side. */
static __attribute__((noinline)) struct result
c_evaluate(uint64_t count_word, uint64_t rhs_word, uint64_t batch_word,
           uint64_t cpu_word, uint64_t precise_word)
{
    long long count = signed64_bits(count_word);
    long long rhs = signed64_bits(rhs_word);
    int batch = signed32_bits((uint32_t)batch_word);
    unsigned int online = (unsigned int)(uint32_t)cpu_word;
    long long difference = count - rhs;
    long long magnitude = abs(difference);
    unsigned int product = batch * online;
    int fast = magnitude > product;
    int rough = count > rhs ? 1 : -1;
    struct result out;
    out.delta = (uint64_t)difference;
    out.magnitude = (uint64_t)magnitude;
    out.product = (uint64_t)product;
    out.route = fast ? 0 : 1;
    out.result = fast ? result_bits(rough) : 0;
    out.exact = result_bits(c_exact(count, rhs));
    out.composed = fast ? result_bits(rough) :
        result_bits(c_exact(signed64_bits(precise_word), rhs));
    return out;
}

static uint64_t h_exact(uint64_t count, uint64_t rhs)
{
    uint64_t count_order = count ^ SIGN64;
    uint64_t rhs_order = rhs ^ SIGN64;
    if (rhs_order < count_order)
        return UINT64_C(1);
    if (count_order < rhs_order)
        return NEGONE;
    return UINT64_C(0);
}

/* Independent unsigned expression of the frozen HIA operations. This is a
 * finite compiler-conformance oracle, not an interpreter or HIA execution. */
static __attribute__((noinline)) struct result
h_evaluate(uint64_t count, uint64_t rhs, uint64_t batch_word,
           uint64_t cpu_word, uint64_t precise)
{
    uint32_t batch32 = (uint32_t)batch_word;
    uint32_t cpu32 = (uint32_t)cpu_word;
    uint32_t product32 = batch32 * cpu32;
    uint64_t difference = count - rhs;
    uint64_t magnitude = difference >= SIGN64 ? UINT64_C(0) - difference : difference;
    uint64_t product = (uint64_t)product32;
    int fast = (product ^ SIGN64) < (magnitude ^ SIGN64);
    uint64_t rough = (rhs ^ SIGN64) < (count ^ SIGN64) ? UINT64_C(1) : NEGONE;
    struct result out;
    out.delta = difference;
    out.magnitude = magnitude;
    out.product = product;
    out.route = fast ? 0 : 1;
    out.result = fast ? rough : 0;
    out.exact = h_exact(count, rhs);
    out.composed = fast ? rough : h_exact(precise, rhs);
    return out;
}

static int same_result(struct result a, struct result b)
{
    return a.delta == b.delta && a.magnitude == b.magnitude &&
           a.product == b.product && a.route == b.route &&
           a.result == b.result && a.exact == b.exact &&
           a.composed == b.composed;
}

static void print_result(struct result value)
{
    printf("[\"%016" PRIx64 "\",\"%016" PRIx64 "\",\"%016" PRIx64
           "\",\"%016" PRIx64 "\",\"%016" PRIx64 "\",\"%016" PRIx64
           "\",\"%016" PRIx64 "\"]",
           value.delta, value.magnitude, value.product, value.route,
           value.result, value.exact, value.composed);
}

/* Explicit diagnostic probes only. Full-domain reasoning is in the separate
 * QF_BV queries; this finite table must never be presented as that proof. */
static const struct input_case cases[] = {
    {"zero", 0, 0, 0, 0, 0, 1, 0, 0},
    {"MIN-minus-zero", SIGN64, 0, 0, 0, SIGN64, 1, 0, NEGONE},
    {"MIN-minus-MAX-wrap", SIGN64, UINT64_C(0x7fffffffffffffff), 0, 1, SIGN64,
        0, NEGONE, NEGONE},
    {"MAX-minus-MIN-wrap", UINT64_C(0x7fffffffffffffff), SIGN64, 0, 1,
        UINT64_C(0x7fffffffffffffff), 0, 1, 1},
    {"MAX-minus-negative-one-is-MIN", UINT64_C(0x7fffffffffffffff), NEGONE, 0, 1,
        UINT64_C(0x7fffffffffffffff), 1, 0, 1},
    {"MIN-minus-one-is-MAX", SIGN64, 1, 0, 1, SIGN64, 0, NEGONE, NEGONE},
    {"threshold-equal", 5, 0, 5, 1, 7, 1, 0, 1},
    {"threshold-above", 6, 0, 5, 1, 6, 0, 1, 1},
    {"threshold-below", 4, 0, 5, 1, 4, 1, 0, 1},
    {"negative-batch-u32-product", UINT64_C(0x100000000), 0, UINT64_C(0xffffffff),
        2, UINT64_C(0x100000000), 0, 1, 1},
    {"product-wraps-to-zero", 1, 0, UINT64_C(0x80000000), 2, 1, 0, 1, 1},
    {"maximum-u32-product-equality", UINT64_C(0xffffffff), 0, UINT64_C(0xffffffff),
        1, UINT64_C(0xffffffff), 1, 0, 1},
    {"unsigned-CPU-bit31", UINT64_C(0x80000000), 0, 1, UINT64_C(0x80000000),
        UINT64_C(0x80000000), 1, 0, 1},
    {"high32-ignored", 6, 0, UINT64_C(0xaaaa000000000005),
        UINT64_C(0x5555000000000001), 6, 0, 1, 1},
    {"negative-fast", UINT64_C(0xfffffffffffffffa), 0, 5, 1,
        UINT64_C(0xfffffffffffffffa), 0, NEGONE, NEGONE},
    {"equal-negative-needs-raw-precise", UINT64_C(0xfffffffffffffffb),
        UINT64_C(0xfffffffffffffffb), 0, 0, UINT64_C(0xfffffffffffffff9),
        1, 0, NEGONE},
    {"precise-must-not-positive-clamp", 0, 0, 1, 1, NEGONE, 1, 0, NEGONE},
    {"precise-equal", 100, 100, 1, 1, 100, 1, 0, 0}
};

int main(void)
{
    uint64_t min_bits = SIGN64;
    uint32_t negative_batch_bits = UINT32_C(0x80000000);
    size_t index, failures = 0;
    if (signed64_bits(min_bits) != LLONG_MIN ||
        signed32_bits(negative_batch_bits) != INT_MIN) {
        fputs("{\"status\":\"PROFILE_REFUSED\"}\n", stderr);
        return 2;
    }
    for (index = 0; index < sizeof(cases) / sizeof(cases[0]); ++index) {
        /* Volatile ordinary reads inhibit whole-table constant folding.
         * They do not stand for READ_ONCE, atomics, or an MM/task authority. */
        volatile struct input_case captured = cases[index];
        struct result c = c_evaluate(captured.count, captured.rhs, captured.batch_word,
                                     captured.cpu_word, captured.precise);
        struct result h = h_evaluate(captured.count, captured.rhs, captured.batch_word,
                                     captured.cpu_word, captured.precise);
        int okay = same_result(c, h) && c.route == captured.expected_route &&
                   c.result == captured.expected_result &&
                   c.composed == captured.expected_composed;
        if (!okay)
            ++failures;
        printf("{\"case\":\"%s\",\"c\":", cases[index].name);
        print_result(c);
        fputs(",\"unsigned_HIA_expression\":", stdout);
        print_result(h);
        printf(",\"equal\":%s}\n", okay ? "true" : "false");
    }
    printf("{\"status\":\"%s\",\"diagnostic_cases\":%zu,\"failures\":%zu,"
           "\"HIA_entries\":0,\"live_authority\":false}\n",
           failures ? "COMPILER_CONFORMANCE_FAILED" : "FINITE_COMPILER_CONFORMANCE_ONLY",
           sizeof(cases) / sizeof(cases[0]), failures);
    return failures ? 1 : 0;
}
