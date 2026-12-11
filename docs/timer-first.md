# Native bounded monotonic timer selection

`src/timer_first.hepta` reads a caller-owned immutable enrollment snapshot.
It selects the earliest absolute deadline in the supplied clock domain and
computes a nonnegative delay until it. For an equal expiry, this internal
snapshot contract chooses the first row (the caller supplies insertion order).
All rows are validated before any result is published, including rows after an
already-due timer.

## Native wire contract

The entry is `f0(readbuf request, mutbuf reply, mutbuf unused) -> u32`. Buffers
must be disjoint. All words are little-endian 64-bit integers:

- Request: (clock sample, record count), followed by exactly that many
  (absolute deadline, opaque wake token) rows. There are at most 128 rows.
  Clock sample and deadline are nonnegative signed nanoseconds. Every token
  is nonzero; no uniqueness or authorization claim is made about tokens.
- Response: (status, token, deadline, delay). The output needs 32 bytes;
  a longer output keeps its suffix. Status 0 selects a row and delay is
  zero iff due. Status 1 means short reply and no buffer is touched.
  Status 2 means malformed input; status 3 means an admitted empty snapshot.
  Both 2 and 3 write zeros after the status word.

The implementation is a fixed-bound linear scan, not Linux's scalable
timer tree. It neither owns queue storage or mutations nor samples a clock,
programs hardware, wakes tasks, or implements Linux timer/syscall policy.
It can consume absolute deadlines produced by a separate deadline-arithmetic
component, but has no build or runtime dependency on it.

```sh
make -f tools/timer_first.mk test-timer-first HEPTA_COMPILER=/absolute/path/to/native-compiler
```

The pinned compiler emitted an independent native ELF object with zero
undefined symbols. The Dot host exercised 4,911 cases against a stable-sort
integer model, including empty/full snapshots, insertion order, malformed
tail rows, protected buffer edges, and no-write checks. The linked .text
matches the emitted object byte for byte. The oracle also rejects a compiled
mutant choosing newest-on-equal-expiry. No full Linux acceptance change.
