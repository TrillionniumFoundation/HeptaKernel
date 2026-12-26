#define div64_long(x, y) div64_s64((x), (y))
static inline s64 div64_s64(s64 dividend, s64 divisor)
{
	return dividend / divisor;
}
