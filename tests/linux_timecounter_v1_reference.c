/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Exact Linux timecounter definitions with an isolated original-C ABI bridge.
 * Complete upstream files and every extracted region are locked.
 * This fixture samples a caller-supplied counter value, not hardware. */
#if !defined(__GNUC__) || !defined(__x86_64__) || defined(__ILP32__)
#error "The original GNU x86-64 LP64 type route is required"
#endif
#if defined(__ASSEMBLY__) || defined(__ASSEMBLER__) || defined(__CHECKER__)
#error "Only the ordinary GNU C type route is selected"
#endif
#if defined(CONFIG_TRACE_BRANCH_PROFILING) || defined(CONFIG_PROFILE_ALL_BRANCHES)
#error "Original non-instrumented unlikely macro selected"
#endif
_Static_assert(__CHAR_BIT__ == 8, "eight-bit bytes");
_Static_assert(sizeof(unsigned int) == 4, "original u32 width");
_Static_assert(sizeof(unsigned long long) == 8, "original u64 width");
_Static_assert(sizeof(unsigned long) == 8 && sizeof(void *) == 8, "LP64 host");

/* Exact original region: __u32 */
typedef unsigned int __u32;

/* Exact original region: __u64 */
__extension__ typedef unsigned long long __u64;

/* Exact original region: u32 */
typedef __u32 u32;

/* Exact original region: u64 */
typedef __u64 u64;

/* Exact original region: unlikely */
# define unlikely(x)	__builtin_expect(!!(x), 0)

/* Exact original region: cyclecounter */
struct cyclecounter {
	u64 (*read)(struct cyclecounter *cc);
	u64 mask;
	u32 mult;
	u32 shift;
};

/* Exact original region: timecounter */
struct timecounter {
	struct cyclecounter *cc;
	u64 cycle_last;
	u64 nsec;
	u64 mask;
	u64 frac;
};

/* Exact original region: cyclecounter_cyc2ns */
static inline u64 cyclecounter_cyc2ns(const struct cyclecounter *cc,
				      u64 cycles, u64 mask, u64 *frac)
{
	u64 ns = (u64) cycles;

	ns = (ns * cc->mult) + *frac;
	*frac = ns & mask;
	return ns >> cc->shift;
}

/* Exact original region: cc_cyc2ns_backwards */
static inline u64 cc_cyc2ns_backwards(const struct cyclecounter *cc, u64 cycles, u64 frac)
{
	return ((cycles * cc->mult) - frac) >> cc->shift;
}

/* Exact original region: timecounter_cyc2time */
static inline u64 timecounter_cyc2time(const struct timecounter *tc, u64 cycle_tstamp)
{
	const struct cyclecounter *cc = tc->cc;
	u64 delta = (cycle_tstamp - tc->cycle_last) & cc->mask;
	u64 nsec = tc->nsec, frac = tc->frac;

	/*
	 * Instead of always treating cycle_tstamp as more recent than
	 * tc->cycle_last, detect when it is too far in the future and
	 * treat it as old time stamp instead.
	 */
	if (unlikely(delta > cc->mask / 2)) {
		delta = (tc->cycle_last - cycle_tstamp) & cc->mask;
		nsec -= cc_cyc2ns_backwards(cc, delta, frac);
	} else {
		nsec += cyclecounter_cyc2ns(cc, delta, tc->mask, &frac);
	}

	return nsec;
}

/* Exact original region: timecounter_init */
void timecounter_init(struct timecounter *tc,
		      struct cyclecounter *cc,
		      u64 start_tstamp)
{
	tc->cc = cc;
	tc->cycle_last = cc->read(cc);
	tc->nsec = start_tstamp;
	tc->mask = (1ULL << cc->shift) - 1;
	tc->frac = 0;
}

/* Exact original region: timecounter_read_delta */
static u64 timecounter_read_delta(struct timecounter *tc)
{
	u64 cycle_now, cycle_delta;
	u64 ns_offset;

	/* read cycle counter: */
	cycle_now = tc->cc->read(tc->cc);

	/* calculate the delta since the last timecounter_read_delta(): */
	cycle_delta = (cycle_now - tc->cycle_last) & tc->cc->mask;

	/* convert to nanoseconds: */
	ns_offset = cyclecounter_cyc2ns(tc->cc, cycle_delta,
					tc->mask, &tc->frac);

	/* update time stamp of timecounter_read_delta() call: */
	tc->cycle_last = cycle_now;

	return ns_offset;
}

/* Exact original region: timecounter_read */
u64 timecounter_read(struct timecounter *tc)
{
	u64 nsec;

	/* increment time by nanoseconds since last call */
	nsec = timecounter_read_delta(tc);
	nsec += tc->nsec;
	tc->nsec = nsec;

	return nsec;
}

/* Bridge only. All original functions above retain their exact source bytes. */
_Static_assert(sizeof(struct cyclecounter) == 24, "original LP64 cyclecounter");
_Static_assert(__builtin_offsetof(struct cyclecounter, read) == 0, "read slot");
_Static_assert(__builtin_offsetof(struct cyclecounter, mask) == 8, "mask slot");
_Static_assert(__builtin_offsetof(struct cyclecounter, mult) == 16, "mult slot");
_Static_assert(__builtin_offsetof(struct cyclecounter, shift) == 20, "shift slot");
_Static_assert(sizeof(struct timecounter) == 40, "original LP64 timecounter");
_Static_assert(__builtin_offsetof(struct timecounter, cc) == 0, "cc slot");
_Static_assert(__builtin_offsetof(struct timecounter, cycle_last) == 8, "last slot");
_Static_assert(__builtin_offsetof(struct timecounter, nsec) == 16, "nsec slot");
_Static_assert(__builtin_offsetof(struct timecounter, mask) == 24, "fraction mask slot");
_Static_assert(__builtin_offsetof(struct timecounter, frac) == 32, "fraction slot");

struct reference_cycle_source {
        struct cyclecounter cc;
        u64 sample;
        volatile u64 callback_count;
        volatile u64 last_callback_return;
};
_Static_assert(__builtin_offsetof(struct reference_cycle_source, cc) == 0,
               "original cyclecounter is the first actual fixture member");

static __attribute__((noinline)) u64 reference_read_sample(struct cyclecounter *cc)
{
        struct reference_cycle_source *source = (void *)cc;
        source->callback_count++;
        source->last_callback_return = source->sample;
        return source->sample;
}

static void reference_construct_source(struct reference_cycle_source *source,
                                       u64 mask, u32 mult, u32 shift, u64 sample)
{
        source->cc.read = reference_read_sample;
        source->cc.mask = mask;
        source->cc.mult = mult;
        source->cc.shift = shift;
        source->sample = sample;
        source->callback_count = 0;
        source->last_callback_return = 0;
}

static void reference_unpack_state(struct timecounter *tc,
                                   struct cyclecounter *cc, const u64 *state)
{
        tc->cc = cc;
        tc->cycle_last = state[4];
        tc->nsec = state[5];
        tc->mask = state[6];
        tc->frac = state[7];
}

static void reference_publish_trace(const struct reference_cycle_source *source,
                                    u64 *trace)
{
        trace[0] = source->callback_count;
        trace[1] = source->last_callback_return;
}

__attribute__((visibility("default")))
void oracle_timecounter_init(const u64 *request, u64 *state, u64 *trace)
{
        struct reference_cycle_source source;
        struct timecounter tc;
        reference_construct_source(&source, request[0], (u32)request[1],
                                   (u32)request[2], request[3]);
        timecounter_init(&tc, &source.cc, request[4]);
        state[0] = 1;
        state[1] = source.cc.mask;
        state[2] = source.cc.mult;
        state[3] = source.cc.shift;
        state[4] = tc.cycle_last;
        state[5] = tc.nsec;
        state[6] = tc.mask;
        state[7] = tc.frac;
        reference_publish_trace(&source, trace);
}

__attribute__((visibility("default")))
u64 oracle_timecounter_read(u64 *state, u64 cycle_now, u64 *trace)
{
        struct reference_cycle_source source;
        struct timecounter tc;
        u64 result;
        reference_construct_source(&source, state[1], (u32)state[2],
                                   (u32)state[3], cycle_now);
        reference_unpack_state(&tc, &source.cc, state);
        result = timecounter_read(&tc);
        state[4] = tc.cycle_last;
        state[5] = tc.nsec;
        state[6] = tc.mask;
        state[7] = tc.frac;
        reference_publish_trace(&source, trace);
        return result;
}

__attribute__((visibility("default")))
u64 oracle_timecounter_cyc2time(const u64 *state, u64 cycle_tstamp, u64 *trace)
{
        struct reference_cycle_source source;
        struct timecounter tc;
        u64 result;
        reference_construct_source(&source, state[1], (u32)state[2],
                                   (u32)state[3], cycle_tstamp);
        reference_unpack_state(&tc, &source.cc, state);
        result = timecounter_cyc2time(&tc, cycle_tstamp);
        reference_publish_trace(&source, trace);
        return result;
}
