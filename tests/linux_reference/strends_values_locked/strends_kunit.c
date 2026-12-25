static void string_test_strends(struct kunit *test)
{
	KUNIT_EXPECT_TRUE(test, strends("foo-bar", "bar"));
	KUNIT_EXPECT_TRUE(test, strends("foo-bar", "-bar"));
	KUNIT_EXPECT_TRUE(test, strends("foobar", "foobar"));
	KUNIT_EXPECT_TRUE(test, strends("foobar", ""));
	KUNIT_EXPECT_FALSE(test, strends("bar", "foobar"));
	KUNIT_EXPECT_FALSE(test, strends("", "foo"));
	KUNIT_EXPECT_FALSE(test, strends("foobar", "ba"));
	KUNIT_EXPECT_TRUE(test, strends("", ""));
}
