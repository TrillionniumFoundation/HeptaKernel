# HIA CPU-time adjustment values

`src/task_cputime_values.hepta` implements the numeric adjustment used by the
pinned Linux `cputime_adjust` implementation. It accepts an owned current sample,
a mutable previous-value record and an independent output record. The tick mode
scales user and system time against scheduler runtime, filters older samples and
preserves both previous counters. The precise mode returns the supplied precise
counters directly.

This is a value component. A scheduler or accounting provider must supply a
coherent sample, select the actual configuration and serialize updates to each
previous record. Its interface is separate from Linux task structures and from
the existing 128-byte HeptaKernel task ledger.

## Fixed sources

The behavioral reference is Linux commit
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d` in `gregkh/linux`:

- [kernel/sched/cputime.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/kernel/sched/cputime.c),
  the precise and tick implementations of `cputime_adjust` and their callers.
- [include/linux/math64.h](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/math64.h),
  the exact product/division contract of `mul_u64_u64_div_u64`.
- [arch/x86/include/asm/div64.h](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/arch/x86/include/asm/div64.h),
  the architecture's wide-product implementation.

The ABI JSON retains complete source identities. No claim depends on a moving
Linux branch. Reading these sources and checking numeric expressions does not
constitute a running Linux differential test.

## Record layout and ownership

All fields are little-endian unsigned 64-bit values. Time units are nanoseconds.
The sole export is `native_task_cputime_adjust_values(readbuf, mutbuf, mutbuf)`
returning a `u64`. Each buffer lowers to pointer and length, giving six x86-64
SysV integer argument words. The three allocations must remain live, sufficiently
allocated and pairwise disjoint throughout the call. No concurrent writer may
change the current sample, and neither mutable root may have concurrent readers
or writers.

| Record | Bytes | Offset | Field |
| --- | ---: | ---: | --- |
| current | 40 | 0 | version, exactly 1 |
| current | 40 | 8 | mode: 0 tick, 1 precise |
| current | 40 | 16 | sampled user nanoseconds |
| current | 40 | 24 | sampled system nanoseconds |
| current | 40 | 32 | scheduler execution runtime |
| previous | 24 | 0 | version, exactly 1 |
| previous | 24 | 8 | previously adjusted user nanoseconds |
| previous | 24 | 16 | previously adjusted system nanoseconds |
| output | 16 | 0 | adjusted user nanoseconds |
| output | 16 | 8 | adjusted system nanoseconds |

Success returns 0 and writes all 16 output bytes. The current record is unchanged.
Precise and retained outcomes leave all previous-record bytes unchanged. An
updated tick outcome writes previous system time, then previous user time, and
then the output; its version remains unchanged. These byte writes are not an
atomic publication protocol. Caller serialization covers the entire operation.

An invalid length, header or mode, or an inadmissible active tick sum, returns
`18446744073709551594`, the unsigned representation of -22, without changing
either mutable record. This is a component record refusal, not a newly defined
Linux syscall error. Every pointer supplied to the function must still refer to
an ordinary valid allocation; the shape checks do not validate arbitrary memory.

## Precise configuration

Mode 1 represents the numeric branch selected in Linux by
`CONFIG_VIRT_CPU_ACCOUNTING_NATIVE`. After record validation, it copies the
current user and system values to output. It ignores scheduler runtime and the
previous values for the result. It does not impose sum, monotonicity or overflow
restrictions on these two values. In particular, smaller precise values are not
clamped against a previous record. A supplied mode number alone does not prove
the real producer used that Linux configuration.

## Tick configuration

Mode 0 follows this order:

1. Admit the previous user-plus-system total only when its mathematical sum fits
   in `u64`. If this total is at least the supplied runtime, return the previous
   values. This filter precedes examination of the current tick ratio.
2. For a newer runtime, set proposed system time to zero when current system time
   is zero. Otherwise, if current user time is zero, set proposed system time to
   the whole runtime. The order also defines the both-zero case as all user time.
3. When both current counters are positive, admit their sum only when it fits in
   `u64`, then compute
   `floor(current_system * runtime / (current_user + current_system))` exactly.
4. Raise proposed system time to the previous system value when necessary and
   derive user time as runtime minus system time. If that user value would be
   smaller than previous user time, retain previous user time and derive system
   time as runtime minus it.
5. Store the new pair into previous and output.

For an updated outcome, both counters are nondecreasing and their sum is exactly
the current runtime. For a retained outcome, both equal the previous pair and
their sum can exceed an older current runtime. The usual sequence guarantee
`user + system == runtime` therefore assumes coherent nondecreasing runtime;
the stale filter deliberately retains the prior pair when this assumption fails.

The overflow restrictions are an explicit component domain restriction. Linux
performs the additions in `u64`; this component does not claim equivalence for
wrapping previous totals or wrapping active ratio denominators. A stale sample
does not require a nonwrapping current total because its ratio is not evaluated.
Zero-counter branches likewise do not evaluate a positive-counter ratio.

## Exact wide product without a wide integer type

The private helper receives `0 < a < d <= 2^64 - 1` and `0 <= b <= 2^64 - 1`.
It returns `floor(a*b/d)` after exactly 64 high-to-low bit steps. These bounds
follow from the admitted positive current system and user counters. Consequently
the quotient is representable, including when the mathematical product needs
128 bits.

After a prefix `p` of `b` has been consumed, the maintained state satisfies
`a*p = q*d + r`, `0 <= r < d` and `0 <= q <= p`. To consume a bit, the helper
first reduces `2*r` by comparing `r` with `d-r`. For a set bit, it then reduces
that remainder plus `a` by comparing it with `d-a`. Each reduction contributes
one carry; their sum may be **two**. The next quotient is `2*q` plus both active
carries, and the next remainder is the selected reduced value. This reestablishes
the invariant for `2*p + bit`.

The selected remainder and quotient values fit in `u64`. The source uses explicit
wrapping operations for temporary candidate expressions; an unselected temporary
may wrap because both operands of `select` are evaluated. Correctness relies on
the selected branch identities and invariant, not on a claim that every temporary
is nonwrapping. The shift count is `63-i` with `0 <= i < 64`. The implementation
does not truncate a wide product before division and does not invoke division or
remainder instructions for this computation.

## Reproduction and current qualification

Check deterministic source text:

```sh
python3 -I -S -B tools/author_task_cputime_values.py --check src/task_cputime_values.hepta
```

Write a new copy with `--write-to` and a previously nonexistent output path.
The text author pins `tools/author_task_rusage_values.py` by complete SHA256
before importing its text-building helpers. It neither compiles nor executes HIA.

Run the independent exact-integer data oracle:

```sh
python3 -I -S -B tests/task_cputime_values_oracle.py --report /owned/new/cputime-oracle.json
```

Both tools explicitly refuse `-O` and `-OO` before accessing their candidate
logic. Report files are created exclusively. Oracle calculations use Python's
exact multiplication and division; a separate recurrence check compares every
step with the mathematical invariant. The data cases exercise configuration
selection, stale and equal runtime, both zero branches, both monotonic clamps,
wide products, component-domain refusals and preservation of refused outputs.

Source regeneration, static inspection and pure-data checks have their own
receipts. They are not compiler acceptance, native calls or a measurement of real
CPU accounting. HIA build and ordinary-buffer execution remain separate gates.

## Accounting integration still required

A real producer must bind this component to scheduler runtime, tick or virtual
time accounting, task/group identity and the correct previous record. It must
provide the serialization corresponding to Linux's previous-time lock. Group
accounting requires its own coherent aggregation; summing separately adjusted
threads is not established equivalent to adjusting the group sample. Configuration
selection, CPU migration, concurrent readers and the lifetime of previous records
also require concrete integration.

The output can supply adjusted nanoseconds to the resource-value sample only
after that authority is implemented. This component does not add task sampling,
RUSAGE selection, child-reap ownership, getrusage/wait4 routing, user-memory
copyout, or a full-kernel acceptance result.
