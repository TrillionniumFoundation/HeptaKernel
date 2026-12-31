# Native HIA atomic64 conditional addition

`src/linux_atomic64_unless_v1.hepta` implements three Linux atomic64 fallback
helpers using the existing x86-64 compare-and-exchange instruction. It adds the
conditional increment needed when a caller attempts to acquire a still-live
counter. The current scheduler and memory call paths remain separately
qualified consumers; this component does not install itself into those paths.

| HIA export | Original Linux fallback | Return |
|---|---|---|
| `f0(slot, addend, unless)` | `raw_atomic64_fetch_add_unless` | Complete original 64-bit value |
| `f1(slot, addend, unless)` | `raw_atomic64_add_unless` | Exactly 0 or 1 |
| `f2(slot)` | `raw_atomic64_inc_not_zero` | Exactly 0 or 1 |

## Calling contract

`slot` must designate an actual 8-byte-aligned, readable and writable atomic64
word in ordinary coherent memory. The caller keeps that allocation alive and
accessible for the entire operation. Concurrent accesses to that word must obey
the atomic protocol. MMIO, invalid pointers, read-only mappings and concurrent
deallocation are outside this calling contract. A geometry predicate cannot
establish those ownership conditions, and no error sentinel consumes a valid
fetch result: every possible 64-bit old value remains representable.

Arguments and `f0`'s return preserve the original signed-64 values as complete
two's-complement bit patterns. Addition wraps modulo 2^64, including crossing
the signed boundary. `f1` returns true when the comparison permits its CAS,
including a zero addend. `f2` rejects a zero counter; it retains the original
atomic64 arithmetic at every other bit pattern, including all-ones to zero.
These are the original atomic64 helpers, whose arithmetic does not saturate.

## Atomic transition

The first `cmpxchg(slot, unless, unless)` observes the actual word without
changing its value. Each retry checks the observed word against `unless`,
computes the complete wrapping sum, then attempts to replace that observed word.
A failed compare-and-exchange passes its **actual observed value** back to the
condition check. If a competing final release has changed the word to zero,
`inc_not_zero` returns false instead of retrying an obsolete nonzero value.

Successful locked x86 compare-and-exchange supplies full ordering. The initial
atomic observation also supplies stronger ordering on the suppressed path than
the original fallback requires. This implementation targets normal shared RAM
value semantics; it does not claim an identical sequence of memory accesses to
the original relaxed load. The retry loop has the original contention-dependent
progress behavior and does not promise a fixed number of iterations.

## Original Linux source

The baseline is `gregkh/linux` commit
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`, matching the repository's Linux 7.3.4
lock. The complete original `include/linux/atomic/atomic-arch-fallback.h` is
retained, including its notices, at
`tests/linux_reference/atomic64_unless_v1_locked/atomic-arch-fallback.h`.
Its SHA-256 is
`df526d6b93b043fb2a25296d82b0c4e4187ef8ddeb4d6789897989f7ad7ed6d0`.

The test extracts the three complete original function definitions unchanged.
An explicit host transport supplies `s64`, an 8-byte atomic64 object, relaxed
loads and full-order compare-and-exchange using the C compiler's atomic
builtins. The original `#if`/fallback branches remain present; no architecture
override is defined. The test compiles this translation unit with `-fwrapv`.
The C FFI observes a real signed64 fetch return and real bool returns separately
from the HIA u64 returns.

## Verification entry

Source and reference checks need no compiler:

```sh
python3 -I -S -B tests/test_linux_atomic64_unless_v1.py \
  --source-only --output /absolute/fresh/source-check
```

Build the native HIA library from an already qualified kernel-profile compiler
directory, then execute the original-Linux comparison separately:

```sh
python3 -I -S -B tools/build_linux_atomic64_unless_v1.py \
  --compiler-dir /absolute/qualified/profiles/kernel \
  --output /absolute/fresh/atomic64-build
python3 -I -S -B tests/test_linux_atomic64_unless_v1.py \
  --library /absolute/fresh/atomic64-build/linux-atomic64-unless.so \
  --output /absolute/fresh/atomic64-native
```

The corresponding Make routes are available independently of the top-level
include. The native route runs the same build and test entries in sequence:

```sh
make -f tools/linux_atomic64_unless_v1.mk check-linux-atomic64-unless-v1 \
  HIA_ATOMIC64_UNLESS_SOURCE_OUTPUT=/absolute/fresh/source-check
make -f tools/linux_atomic64_unless_v1.mk native-linux-atomic64-unless-v1 \
  HIA_ATOMIC64_UNLESS_COMPILER_DIR=/absolute/qualified/profiles/kernel \
  HIA_ATOMIC64_UNLESS_NATIVE_OUTPUT=/absolute/fresh/atomic64
```

The campaign checks complete 64-bit boundaries, every single bit and its
inverse, deterministic mixed values, zero-add updates and continuous retained
owners. Separate native HIA and original C allocations carry their own states.
Eight-thread campaigns test capped addition, fetch-result uniqueness, live
increments and zero refusal. Two-thread campaigns race final release against
acquisition and reject zero resurrection. Every allocation has unchanged
neighboring guard words. Thread deadlines and a separate worker's 90-second
timeout bound a failed implementation's execution.

The report records actual calls and concurrent outcomes. It does not infer an
observed CAS-retry count from concurrency, and it does not claim a complete
memory-order litmus suite, guest execution or runtime adoption.
The test rejects Python `-O` and `-OO` before creating an output directory so
that its assertions cannot be removed by optimized execution.

The build entry reuses the full original
`bootstrap_hia_kernel.validate_compiler` admission, including all retained
compiler generations and the original kernel lock. It executes two empty-PATH
HIA compilations, requires identical ELF objects and no undefined symbols,
checks two locked compare-and-exchange instruction sites, then links with
`-shared -Bsymbolic --no-undefined -z noexecstack`. `-Bsymbolic` binds the helpers'
internal calls to their own exports. The entry retains every command's stdout,
stderr and exit status. `compile.stdin.hepta` retains the exact bytes given to
both compiler invocations, and each command records that file's identity.
Timeout records distinguish an unavailable captured stream from an empty one.
The entry rechecks source, test, library and compiler
qualification identities before reporting success. Building does not execute
the produced library. The separate native test retains its own report and uses
the actually compiled HIA library for the HIA side.

## Recorded native qualification

The retained ai395 execution used the original kernel-profile compiler
qualification and two actual HIA compiler invocations. Both produced the same
2,040-byte object with no undefined symbols and two locked compare-and-exchange
instruction sites. The final native campaign executed the following calls on
each implementation independently:

| Campaign | HIA calls | Original Linux C calls |
|---|---:|---:|
| Sequential full-width values and retained owners | 7,692 | 7,692 |
| Concurrent capped addition, live/zero increments and last-reference races | 14,592 | 14,592 |
| Total final campaign | 22,284 | 22,284 |

The sequential cases include 1,465 negative signed C fetch returns, 2,296 HIA
fetch returns above `UINT32_MAX`, and 150 successful zero-add results. The last
reference campaign alternated thread start order: both sides observed 64
release-first outcomes and 64 acquisition-first outcomes, with zero
resurrections. These are recorded outcomes, not a required schedule distribution
for subsequent runs.

Two independently compiled error controls were detected by native assertions:
ignoring the `unless` comparison and truncating the fetch result to 32 bits.
Each control was compiled twice; both workers exited with assertion failures,
without a crash or timeout. Control call counts were not observed and are not
added to the successful campaign totals.

| Artifact | SHA-256 |
|---|---|
| HIA source | `f156ca25281901d275b9a1abfed762eaa63e9c1762b72fba34498097a5bc8264` |
| Qualified compiler | `b19fe9a9388a8f1fee38dda4549a7728ec88265d6cc51a571737afeb7e190a78` |
| HIA object | `ab9f7d94ef555e91b8e559503ca181dda8915622d1841b9cb8acb4562d96d86e` |
| Native HIA library | `521e0b1a17e0c32ff6c4bc80e027fa83c1602a36b13ec97b48cd55e645949b41` |
| Final test driver | `01a186b985d098970ddcee68487e17bde56f32101b1ba30c0dc9a1c3d92ac9f1` |
| Build entry | `361e7a95c66437a7d810d19d7868be17de1d10bb72d3481583c7456f9bc22513` |

The final `formal-r4/` execution ran the published Make route, including the
published build entry and optimization-resistant native test. It reproduced
the same object and library as the initial execution. The table above counts
only that final campaign.

The evidence archive retains the compile/link commands and streams, all four
successful native campaigns, the historical test-driver revisions, original C
translation units and libraries, both failed error-control reports, and
complete source files. The first run observed only release-first last-reference
outcomes and is retained as such; later runs broadened thread start order
without changing the HIA object or library. Local source checks and the `-O` /
`-OO` rejection results are also retained and count no native calls. The archive
and per-member identity index are under
`validation/linux-atomic64-unless-native-v1-20261231/`.

This closes the standalone three-helper implementation and native value/race
test gap. It does not assert scheduler integration, memory-owner lifecycle
integration, interrupt/NMI safety, a bounded retry count, guest acceptance, or
completion of the whole Linux rewrite.
