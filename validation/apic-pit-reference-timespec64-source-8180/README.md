# Time64 admission for the existing PIT reference window

This source candidate connects normalized Linux-style seconds/nanoseconds to the existing bounded PIT reference-window caller. The new export is `native_pit_reference_timespec64(seconds_bits:u64,nanoseconds_bits:u64,poll_budget:u64)->u64`, with source effects `(privilege,trap)`.

The complete parent is `src/x86_apic_pit_reference.hepta`, blob `ac5df0ef7c5a3d0d2d6406be411c9d4541535d54`. The candidate preserves all twelve existing function bodies and every old export and signature. It adds one export and appends two functions. The new wrapper delegates to the original `f11`, which already composes PIT preparation, gate start, finite polling and stop through `f7`, `f8`, `f9`, and `f10`.

The original parent file, its composition assertion, its build targets and its test/owner paths remain unchanged. This candidate is a new `.hepta.in` unit with the parent `hepta.hia.program.kernel-tlb.v1` profile retained. No compiler or new binary ABI has been observed.

## Exact admission and integer conversion

The first call is to a private complete-body copy of `native_linux_timespec64_valid` from `src/linux_timespec64_checked.hepta.in` (`c0abc1380724d87cc6c6b4b98a44be915d39d1a6`). Only its declaration name changes to `pit_reference_timespec64_valid`; its source header and exports are not copied. It interprets u64 bit patterns as nonnegative signed seconds and nanoseconds below one billion. The other three time64 exports, including the saturating conversion, are not called or embedded.

After normalization, the wrapper requires seconds to be exactly zero and a poll budget from 1 through 1,073,741,824. It computes in u64 arithmetic:

```
cycles = (nanoseconds * 1193182 + 999999999) / 1000000000
```

Integer division rounds down, so this expression rounds a positive nominal duration upward to a PIT count. The largest intermediate over all normalized nanoseconds is 1,193,182,998,806,817, strictly below 2^51 and the u64 wrap boundary. The denominator is fixed and nonzero. The count must lie in 1,024 through 60,000 before its exact narrowing to u16.

For each count k, the complete integer-nanosecond interval is:

```
floor((k - 1) * 1000000000 / 1193182) + 1
    <= nanoseconds <=
floor(k * 1000000000 / 1193182)
```

The accepted nanosecond range is exactly 857,372 through 50,285,706 inclusive. Its immediate neighbors map to 1,023 and 60,001 and are rejected. Zero duration, negative seconds/nanoseconds bit patterns, nonzero seconds and malformed nanoseconds are also rejected. A generally valid Linux timespec can be outside this bounded interface's range.

Every new refusal returns 6 before entering `f11` or issuing a device operation. The copied predicate is pure. The new checked division has a fixed nonzero denominator. An accepted call passes the poll budget unchanged and returns the complete u64 result of `f11`.

## Delegated behavior and hardware limits

The parent `f11` validates its budget, prepares through `f7`, and then starts the gate through `f8`. After `f9` returns, it calls `f10` to stop, including after poll exhaustion. A failed stop takes precedence over the poll result. Earlier preparation or gate-start failures retain the parent's original behavior; no new rollback is introduced.

Normal status values remain 0 (success), 6 (invalid arguments), 9 (unexpected gate or speaker state), 10 (control readback failure), 11 (count-latch failure), and 12 (poll exhaustion). Observing a status requires a normal delegated return. Device errors can follow device writes. The no-device-access property applies only to the new pre-delegation refusal paths.

The unchanged latch check admits a count from requested minus 1,024 cycles through requested. The parent's documentation expressly limits this readback rule and its timing evidence. Rounding a nominal duration upward does not remove that tolerance or establish an elapsed-time lower bound. Poll budget counts iterations, not elapsed nanoseconds. Exclusive PIT/speaker ownership, the fixed hardware environment, normal device access and the original execution premises remain external obligations.

This is a bounded reference-window parameter interface. It supplies no sleeping task, scheduler handoff, signal interruption/restart, remainder copyout, wall clock, monotonic clocksource or nanosleep syscall.

## Primary sources

All Linux references use `gregkh/linux` commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`:

- `include/linux/time64.h`, blob `9934331c7b86b7fb981c7aec0494ac2f5e72977e`, supplies the full validity predicate.
- `include/vdso/time64.h`, blob `b40cfa2aa33c8dea1aa431cdf7af97ab45b7f9fb`, defines `NSEC_PER_SEC=1000000000L`.
- `include/linux/timex.h`, blob `7014ccc638fc7bb1abd7397c67ffbfc6b8c6e5f7`, defines `PIT_TICK_RATE=1193182ul`.

The whole files and original retrieval responses are retained. The nominal source constant does not authenticate the current physical clock or inherit a historical QEMU campaign.

## New static method, currently not run

`tools/check_x86_pit_reference_timespec64_source.mjs` is a new source-text and integer-data checker. It binds fourteen whole inputs and checks the complete parent/candidate forward and inverse transformations, private predicate rename, and existing APIC/PIT/f11 composition. Only the two appended functions receive new typed CFG and arithmetic checks. The twelve parent bodies are inherited by whole-byte equality, without simulating or proving their x86 operations.

Its frozen finite plan covers all 58,977 accepted count intervals, their endpoints and midpoints (176,931 comparisons), 1,377 abstract admission vectors and nine refusal controls. The rounded-numerator formula is compared with an independent quotient/remainder formula. Interval inequalities establish the contiguous integer domain; sampled points provide supplementary checks. There is no HIA interpreter or delegated target call.

Complete static parser definitions are copied as text from the published statx checker, with four reversible edits to admit and count typed checked division. Complete stable-file I/O definitions are copied unchanged. No old module is imported or called. An unrun first draft used an incorrect parent-path preflight expression for a fresh output directory; that single line was corrected before any syntax check or invocation. Both immutable source identities and the exact correction remain recorded.

The recipe requires fresh output and streams, whole input reads, a cleared environment, a 30-second work timeout with a 5-second kill grace, and a 128 MiB V8 old-space limit. Source, preparation and actual observations remain separate. At this source stage there have been zero checker, HIA, compiler, old method, device, target or guest calls; no syscall or whole-system gate is promoted.
