static inline int parity8(u8 val)
{
	/*
	 * One explanation of this algorithm:
	 * https://funloop.org/codex/problem/parity/README.html
	 */
	val ^= val >> 4;
	return (0x6996 >> (val & 0xf)) & 1;
}
