# Native HIA time64 deadline arithmetic

`src/time_deadline.hepta` supplies a bounded arithmetic component for the
monotonic timeout path. It consumes a sampled nonnegative nanosecond clock and
makes no clock reads itself. This supports later Linux time syscall work
without coupling clock arithmetic to the IRQ scheduler or to userspace
pointer admission.

The native entry is `f0(readbuf request, mutbuf reply, mutbuf unused) -> u32`.
Input and output must be disjoint caller-owned buffers. The exact 32-byte
request contains four little-endian 64-bit words: signed seconds, signed
nanoseconds, nonnegative signed clock sample, then an unsigned mode
(0 = relative, 1 = absolute). The 24-byte reply contains a zero-extended status,
the deadline in nanoseconds, and the nonnegative remaining nanoseconds in that
same time domain. A larger reply leaves every suffix byte untouched.

- Short reply: return 1 without accessing request or changing any output.
- Wrong request length, negative timestamp fields or sample, nanosecond field
  outside [0, 1 billion), or unknown mode: return 2 and write (2, 0, 0).
- Valid request: return 0 and write (0, deadline, remaining). A deadline at or
  before the sample has zero remaining. Relative additions saturate at the
  signed kernel time ceiling. Seconds at the Linux `KTIME_SEC_MAX` threshold
  saturate even when the mathematical nanosecond value would fit, matching
  the `ktime_set` convention in the
  [Linux ktime helper](https://github.com/torvalds/linux/blob/master/include/linux/ktime.h).

This does not use `clock_nanosleep` flags as part of the internal ABI. It
does not implement syscall dispatch, copy_from_user, timer slack, time
namespaces, realtime-clock changes, signals/restart, hrtimer queueing or
task wakeup. Coverage and full Linux acceptance remain unchanged.

Run from the repository root with the existing pinned compiler:

```sh
make -f tools/time_deadline.mk test-time-deadline HEPTA_COMPILER=/absolute/path/to/native-compiler
```

On the Dot x86-64 host the locked compiler emitted an undefined-symbol-free
object. The test verifies exact object/shared-object text identity and compares
6,673 native calls to an independent Python integer model, including exact
saturation boundaries, invalid fields and lengths, unaligned buffers,
preservation checks, and read-only/inaccessible page edges. It also builds an
early-saturation native mutant and requires the model to reject it.
