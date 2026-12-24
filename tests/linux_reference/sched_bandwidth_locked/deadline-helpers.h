static inline bool dl_time_before(u64 a, u64 b)
{
	return (s64)(a - b) < 0;
}
#define DL_SCALE		10
