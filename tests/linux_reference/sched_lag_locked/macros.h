#define TICK_NSEC ((NSEC_PER_SEC+HZ/2)/HZ)
#define NSEC_PER_SEC	1000000000L
#define __clamp(val, lo, hi)	\
	((val) >= (hi) ? (hi) : ((val) <= (lo) ? (lo) : (val)))
