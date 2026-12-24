static void string_test_strnlen(struct kunit *test)
{
	size_t buf_size;
	char *buf, *s;

	buf_size = PAGE_ALIGN(STRING_TEST_MAX_LEN + STRING_TEST_MAX_OFFSET + 1);
	buf = vmalloc(buf_size);
	KUNIT_ASSERT_NOT_ERR_OR_NULL(test, buf);

	memset(buf, 'A', buf_size);

	for (size_t offset = 0; offset < STRING_TEST_MAX_OFFSET; offset++) {
		for (size_t len = 0; len <= STRING_TEST_MAX_LEN; len++) {
			s = buf + buf_size - 1 - offset - len;
			s[len] = '\0';

			if (len > 0)
				KUNIT_EXPECT_EQ(test, strnlen(s, len - 1), len - 1);
			if (len > 1)
				KUNIT_EXPECT_EQ(test, strnlen(s, len - 2), len - 2);

			KUNIT_EXPECT_EQ(test, strnlen(s, len), len);

			KUNIT_EXPECT_EQ(test, strnlen(s, len + 1), len);
			KUNIT_EXPECT_EQ(test, strnlen(s, len + 2), len);
			KUNIT_EXPECT_EQ(test, strnlen(s, len + 10), len);

			s[len] = 'A';
		}
	}

	vfree(buf);
}
