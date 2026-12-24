// SPDX-License-Identifier: GPL-2.0-only
/* Host assertion/ABI adapter for the unchanged three ordinary KUnit bodies. */
#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>
#include <linux/base64.h>

struct kunit { unsigned failures; unsigned assertions; };
static unsigned calls, encode_calls, decode_calls, negative_calls;

static void require(int ok, const char *message)
{
	if (!ok) { fprintf(stderr, "%s\n", message); exit(3); }
}

static void record_assertion(struct kunit *test, int pass, int line)
{
	test->assertions++;
	if (!pass) { test->failures++; fprintf(stderr, "assertion failed at %d\n", line); }
}

#define KUNIT_EXPECT_EQ(t, a, b) record_assertion((t), (long long)(a) == (long long)(b), __LINE__)
#define KUNIT_EXPECT_STREQ(t, a, b) record_assertion((t), strcmp((a), (b)) == 0, __LINE__)
#define KUNIT_EXPECT_MEMEQ(t, a, b, n) record_assertion((t), memcmp((a), (b), (n)) == 0, __LINE__)

#if HOST_NATIVE
extern uint64_t native_linux_base64_encode_v1(void *, uint64_t, const void *, uint64_t, uint64_t, uint64_t);
extern uint64_t native_linux_base64_decode_v1(void *, uint64_t, const void *, uint64_t, uint64_t, uint64_t);
static int native_result(uint64_t result)
{
	if (result == UINT64_MAX) return -1;
	require(result <= INT_MAX, "invalid native return for defined original case");
	return (int)result;
}
#else
extern int original_base64_encode(const u8 *, int, char *, bool, enum base64_variant);
extern int original_base64_decode(const char *, int, u8 *, bool, enum base64_variant);
#endif

static void transcript(char op, const void *src, size_t slen, const void *dst,
		       size_t cap, bool padding, enum base64_variant variant, int rc)
{
	const unsigned char *s = src, *d = dst;
	printf("CALL %c %zu %zu %u %u %d ", op, slen, cap, padding, variant, rc);
	for (size_t i = 0; i < slen; i++) printf("%02x", s[i]);
	printf(" ");
	for (size_t i = 0; i < cap; i++) printf("%02x", d[i]);
	printf("\n");
	calls++; if (op == 'E') encode_calls++; else decode_calls++;
	if (rc == -1) negative_calls++;
}

static int host_encode(const u8 *src, int len, char *dst, size_t cap, bool padding, enum base64_variant variant)
{
	require(len >= 0 && len <= 26 && cap == 128, "unexpected original fixed encode shape");
	memset(dst, 0x91, cap);
#if HOST_NATIVE
	int rc = native_result(native_linux_base64_encode_v1(dst, cap, src, (uint64_t)len, padding, variant));
#else
	int rc = original_base64_encode(src, len, dst, padding, variant);
#endif
	require(rc >= 0 && (size_t)rc < cap, "unexpected encode length before original NUL write");
	for (size_t i = (size_t)rc; i < cap; i++) require((unsigned char)dst[i] == 0x91, "encode tail changed");
	transcript('E', src, (size_t)len, dst, cap, padding, variant, rc);
	return rc;
}

static int host_decode(const char *src, int len, u8 *dst, size_t cap, bool padding, enum base64_variant variant)
{
	require(len >= 0 && len <= 36 && (cap == 128 || cap == 64 || cap == 8), "unexpected original fixed decode shape");
	memset(dst, 0x91, cap);
#if HOST_STRICT_PROBE
	fprintf(stderr, "BEFORE_DECODE %d %u %u ", len, padding, variant);
	for (int i = 0; i < len; i++) fprintf(stderr, "%02x", (unsigned char)src[i]);
	fprintf(stderr, "\n");
#endif
#if HOST_NATIVE
	int rc = native_result(native_linux_base64_decode_v1(dst, cap, src, (uint64_t)len, padding, variant));
#else
	int rc = original_base64_decode(src, len, dst, padding, variant);
#endif
	require(rc == -1 || (rc >= 0 && (size_t)rc <= cap), "unexpected decode length");
	if (rc >= 0) for (size_t i = (size_t)rc; i < cap; i++) require(dst[i] == 0x91, "decode tail changed");
	transcript('D', src, (size_t)len, dst, cap, padding, variant, rc);
	return rc;
}

/* GCC object size is taken at each unchanged original local-array call site. */
#define base64_encode(s,n,d,p,v) host_encode((s),(n),(d),__builtin_object_size((d),0),(p),(v))
#define base64_decode(s,n,d,p,v) host_decode((s),(n),(d),__builtin_object_size((d),0),(p),(v))
#include "base64_kunit_body.inc"

int main(void)
{
	setvbuf(stdout, NULL, _IONBF, 0);
	struct kunit test = {0};
	base64_std_encode_tests(&test);
	base64_std_decode_tests(&test);
	base64_variant_tests(&test);
	printf("SUMMARY %u %u %u %u %u %u\n", calls, encode_calls, decode_calls,
	       negative_calls, test.assertions, test.failures);
	return test.failures ? 1 : 0;
}
