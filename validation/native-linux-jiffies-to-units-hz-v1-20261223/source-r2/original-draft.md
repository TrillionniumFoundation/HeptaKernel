# LP64 jiffies-to-units HIA draft

This unexecuted draft implements the pinned Linux `jiffies_to_msecs`, `jiffies_to_usecs` and `jiffies_to_nsecs` supplied-value semantics. Source/model/native qualification is pending. The existing jiffies64 candidate is unchanged.

The complete HIA has six functions, 26 blocks and 149 IR instructions. Three public wrappers use two raw u64 words plus an eight-byte mutable output. Invalid output geometry or normalized HZ outside12..12287 returns raw u64 -EINVAL before GCD, division or stores. The private common function uses six flattened argument words and at most three active source frames. The prior GCD and divider are retained by private-symbol renaming only.

## Exact Linux arithmetic

For a positive unit U and HZ, let g=gcd(U,HZ), N=U/g, D=HZ/g, and P=(ticks*N) modulo2^64.

* Milliseconds: narrow to u32 after computing ((P+D-1) modulo2^64)/D. This preserves the direct integer multiplier, the exact-HZ-multiple division branch and the generic LP64 DIV_ROUND_UP branch.
* Microseconds: narrow to u32 after P/D. The admitted HZ range is below Linux's USEC_PER_SEC build limit.
* Nanoseconds: multiply the already narrowed microsecond result by1000 in u64. This is the exact inline jiffies_to_nsecs definition.

The integer divide rounds downward after the specified wrap. The final u32 narrowing is mandatory in the first two Linux interfaces. For example, one tick at HZ13 gives76923 microseconds and76923000 nanoseconds through these interfaces, while the separate jiffies64_to_nsecs interface gives76923076. At HZ1000, the milliseconds interface returns the low32 bits of ticks.

## Pinned definitions

The reference is Linux commit7595a62d45ee1a2297eafa5f2ef5d0a45142d84d. Complete time.c, jiffies.h, timeconst.bc and the LP64/type/division definitions establish the function branches, integer widths and reduced constants. Complete math.h plus the kernel/const/vdso/uapi header chain establishes DIV_ROUND_UP as (((n)+(d)-1)/(d)). This macro's u64 addition can wrap and must not be replaced by an unbounded mathematical ceiling.

The typed-text interpreter retains the prior parser, integer operations, checked view stores, carrier checks, GCD/divider observations and fuel limits. Seven exact edits add the third entry, six-function order and the private mode carrier. The HIA's ten complete edits and both whole inverses are retained.

No compiler output, machine stack, syscall, guest or default-runtime acceptance is claimed for this draft. The three-export metadata size992 is a source expectation pending compilation.
