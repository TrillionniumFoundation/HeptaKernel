// SPDX-License-Identifier: GPL-2.0-only
/* In-memory literal parameter rows from the unchanged original glob KUnit body. */
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <stdbool.h>
#include <string.h>
#include <linux/glob.h>

struct kunit { const void *param_value; unsigned assertions; unsigned failures; };
static unsigned calls, extension_calls;
static void require(int ok, const char *message)
{
	if (!ok) { fprintf(stderr, "%s\n", message); exit(3); }
}

static void assertion(struct kunit *test, int pass, int line)
{
	test->assertions++;
	if (!pass) { test->failures++; fprintf(stderr, "assertion failed at %d\n", line); }
}

#define KUNIT_EXPECT_EQ_MSG(test, a, b, ...) assertion((test), (a) == (b), __LINE__)
#define KUNIT_PARAM_DESC_SIZE 256
#define KUNIT_ARRAY_PARAM(...)

#if HOST_NATIVE
extern uint64_t native_linux_glob_match_v1(const void *, uint64_t, const void *, uint64_t);
extern uint64_t native_linux_glob_match_len_v1(const void *, uint64_t, const void *, uint64_t);
#else
extern bool original_glob_match(const char *, const char *);
extern bool original_glob_match_len(const char *, const char *, size_t);
#endif

static bool host_match(const char *pat, const char *str)
{
	size_t plen = strlen(pat), slen = strlen(str);
	require(plen <= 32 && slen <= 32, "unexpected original literal extent");
#if HOST_NATIVE
	uint64_t a = native_linux_glob_match_v1(pat, plen+1, str, slen+1);
	uint64_t b = native_linux_glob_match_len_v1(pat, plen+1, str, slen);
#else
	uint64_t a = original_glob_match(pat, str);
	uint64_t b = original_glob_match_len(pat, str, slen);
#endif
	require(a <= 1 && b <= 1 && a == b, "bounded extension differs from original ordinary call");
	printf("CALL %zu %zu %llu %llu ", plen, slen, (unsigned long long)a, (unsigned long long)b);
	for (size_t i=0; i<plen+1; i++) printf("%02x", (unsigned char)pat[i]);
	printf(" ");
	for (size_t i=0; i<slen+1; i++) printf("%02x", (unsigned char)str[i]);
	printf("\n"); calls++; extension_calls++;
	return a != 0;
}

#define glob_match(p,s) host_match((p),(s))
#include "glob_kunit_body.inc"

int main(void)
{
	struct kunit test = {0};
	for (size_t i=0; i<sizeof(glob_test_cases)/sizeof(glob_test_cases[0]); i++) {
		test.param_value = &glob_test_cases[i];
		glob_test_match(&test);
	}
	printf("SUMMARY %u %u %u %u\n", calls, extension_calls, test.assertions, test.failures);
	return test.failures ? 1 : 0;
}
