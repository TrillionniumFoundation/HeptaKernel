# Supplied-value Linux jiffies, timespec64 and clock_t conversions

This independent candidate implements four complete definitions from Linux `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`, `kernel/time/time.c`. It does not read a clock. Source controls and all machine stages remain unexecuted at this preparation checkpoint.

## Selected interface

The target is little-endian x86_64 LP64: unsigned long and clock_t are 64 bits, USER_HZ=100, and there is no preprocessor override. Every entry receives a full raw u64 value, raw u64 HZ and a resident mutable output. Only HZ is normalized to low u32. Its admitted range is 12 through 12,287. A future integration must supply the configured kernel HZ.

| Export | Exact output |
| --- | --- |
| native_linux_jiffies_to_timespec64_hz_v1 | 16 bytes: seconds at 0, nanoseconds at 8 |
| native_linux_jiffies_to_clock_t_hz_v1 | 8-byte clock_t representation |
| native_linux_clock_t_to_jiffies_hz_v1 | 8-byte unsigned-long jiffies |
| native_linux_jiffies_64_to_clock_t_hz_v1 | 8-byte u64 result |

All words are little-endian. Successful status is zero, including all-one result data. Wrong shape or normalized HZ returns raw EINVAL 18446744073709551594 and preserves the entire output. Shape precedes profile checks and division. All arithmetic finishes before stores. The existing synchronous, disjoint mutable-view/no-fault caller contract is retained.

clock_t has a signed-long C type. Its output contains the complete two's-complement representation. The pinned GCC 14.2 document at commit `04696df09633baf97cdbbdd6e9929b9d472161d3` explicitly defines two's-complement integers and conversion to signed integers by modulo 2^N without a signal. This documents the selected target; it is not a C compiler execution or a claim for arbitrary ISO C implementations.

## Exact arithmetic

Let M=2^64, X be the complete input, H the normalized HZ, and T=floor((1,000,000,000+floor(H/2))/H). Full original TICK_NSEC, USER_HZ, type definitions and generated-header rules are pinned.

timespec64 first calculates N=(X*T) mod M, then emits floor(N/1,000,000,000) and its remainder. It does not saturate. Seconds remain below 2^35 and nanoseconds below one billion, fitting both signed fields.

The forward clock branch condition is T modulo 10,000,000 equals zero. Its admitted HZ members are 20, 25, 50 and 100; HIA calculates the original condition rather than a table. In the lower exact branch, jiffies_to_clock_t returns (X*floor(100/H)) mod M, whereas jiffies_64_to_clock_t returns floor(((X*100) mod M)/H). At X=18446744073709551615, H=20, these yield 18446744073709551611 and 922337203685477575. The separate order is mandatory.

Other original forward branches divide X by floor(H/100), or return floor(((X*T) mod M)/10,000,000). At H=100 both forward entries preserve the complete raw word.

clock_t_to_jiffies keeps its inclusive guard. For H divisible by 100 the threshold is floor((M-1)/(H/100)). Otherwise it is (floor((M-1)/H)*100) mod M, preserving left associativity and the threshold multiplication's own wrap. X at or above it returns M-1. Below it the original multiply, or wrapped multiply then division, is retained. At H=200, equality to 9223372036854775807 saturates; changing >= to > would instead yield M-2.

## Source and checks

There are six functions, 35 blocks and 253 IR instructions. Four wrappers call one conversion function and the original 64-round u64/u32 divider. The divider is reused by name replacement only. A complete positioned inverse restores the entire 16,218-byte parent module. Author and interpreter full inverses are also retained, including exact-position restoration of deleted fragments.

Each export has parameter codes [1,1,7], four flattened words, result code 1, effects12 and contract1. Four ABI records require 32+320*4=1,312 metadata bytes. These are source expectations, not compiled ABI or stack results. The original toolchain lock and capacities remain unchanged.

The typed interpreter checks the exact acyclic call graph, all edge/call types and effects, canonical booleans, every shift/store and function-wide SSA uniqueness. It allows at most three active frames, 6,144 public instructions and 896 public blocks. Each division retains 1,096 instructions/195 blocks/64 rounds and requires a nonzero u32 divisor. Admitted public paths make at most four divider calls.

The proposed 26 controls bind 34 data pins: 29 complete Linux files, the GNU integer document, the original profile lock and three complete parent fixtures. This selected dependency set is not a complete Linux preprocessing closure. The independent Python wide-integer reference imports no HIA, author, interpreter or machine code.

Prepared coverage is 53,892 corpus rows (53,712 successful, 180 refused), every admitted HZ per export, 112 literals at eight offsets, 27 profile literals, all 12,276 profile calculations, 81 divider traces, 32 actual HIA semantic variants and 28 parser refusals. Three parser variants target cross-block SSA collisions, including instruction/block-parameter collisions. Complete roots and guards are observed.

Execution requires a separately reviewed stdlib-only request and barrier. Original reports, observations and full streams must be saved without rewriting full-width integers. This source preparation changes no shared native registry, helper, Make target, workflow, prior cohort, syscall or default runtime and claims no new native or global completion.
