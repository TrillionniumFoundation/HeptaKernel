static inline bool __attribute__((nonnull(1, 2)))
strends(const char *str, const char *suffix)
{
	unsigned int str_len = strlen(str), suffix_len = strlen(suffix);

	if (str_len < suffix_len)
		return false;

	return !(strcmp(str + str_len - suffix_len, suffix));
}
