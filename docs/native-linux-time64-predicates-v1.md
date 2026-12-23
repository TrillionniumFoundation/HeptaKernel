# Linux timespec64 predicates, ordinary V1 source

This component implements two Linux helpers as closed ordinary HIA:

```text
native_linux_timespec64_equal_v1(lhs:readbuf, rhs:readbuf) -> u64
native_linux_timespec64_is_epoch_v1(value:readbuf) -> u64
```

Both exports use the unchanged `hepta.hia.program.disjoint.v1` profile. The
component contains three functions, 14 blocks and 61 instructions, with two new
predicate functions and one existing byte-read helper adapted by name alone.
There are no imports, mutable parameters, stores or retained views. The
[deterministic author](../tools/author_linux_time64_predicates_v1.py) emits HIA
text, its [ABI](../compatibility/native-linux-time64-predicates-v1-abi.json) and
the [Linux lock](../compatibility/native-linux-time64-predicates-v1-linux-source-lock.json).

## Exact pinned semantics

The complete checked-in
[`include/linux/time64.h`](../tests/linux_reference/time64_locked/include/linux/time64.h)
is pinned to Linux commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d` by byte
length, SHA-256 and Git blob identity. Its `timespec64_equal` compares both
corresponding fields, and `timespec64_is_epoch` tests that both fields are zero.
The predicates have no canonical-nanosecond or nonnegative-seconds precondition.

Each admitted view is exactly 16 bytes, representing the x86-64 LP64 layout:

| Byte range | Field | Representation |
| --- | --- | --- |
| 0–7 | `tv_sec` | Full signed64, little-endian two's-complement |
| 8–15 | `tv_nsec` | Full signed64, little-endian two's-complement |

The HIA reader reconstructs each eight-byte field into a u64 word. Equality of
these complete bit patterns equals equality of the corresponding signed64
integers, including the minimum signed value. Testing the complete word against
zero likewise preserves Linux's result. No arithmetic conversion,
normalization, narrowing or saturation occurs.

| Predicate and inputs | Result |
| --- | ---: |
| Equal `(-1, -1)` and `(-1, -1)` | 1 |
| Equal `(INT64_MIN, INT64_MAX)` and itself | 1 |
| Equal `(0, 1000000000)` and `(1, 0)` | 0 |
| Equal `(0, 0)` and `(4294967296, 0)` | 0 |
| Is epoch `(0, 0)` | 1 |
| Is epoch `(-1, 1000000000)` | 0 |
| Is epoch `(0, INT64_MIN)` | 0 |

Equal durations expressed with different raw fields can therefore compare
unequal. Negative or noncanonical nanoseconds are accepted and participate in
the predicate without an error result.

## ABI and memory admission

| Item | `equal` | `is_epoch` |
| --- | --- | --- |
| Public arguments | `lhs:readbuf, rhs:readbuf` | `value:readbuf` |
| Parameter codes | `[6, 6]` | `[6]` |
| Scalar register words | 4 | 2 |
| Result | u64, code 1 | u64, code 1 |
| Effects | `read,trap`, mask 10 | `read,trap`, mask 10 |
| Metadata contract | 1 | 1 |
| Mutable output index | `None` | `None` |
| Admitted results | 0 or 1 | 0 or 1 |
| Exact-shape refusal | Encoded EINVAL | Encoded EINVAL |

Encoded EINVAL is u64 `18446744073709551594`, the two's-complement encoding of
-22. Every public view length is checked for exact equality to 16 in the entry
block, before every helper call and memory load. Either a shorter or longer
view is refused. In particular, a valid-length first view is never read when
the second view has the wrong length. Refusal performs zero loads and zero
stores and calls no private helper.

The shape status is a borrowed-view adapter. The upstream helpers accept
structure pointers and do not return an errno for a view length. On admitted
shapes, both HIA predicates return the same Boolean value as the pinned helper.
The HIA implementation reads all fields of every admitted view: 32 byte loads
for equality and 16 for the epoch predicate. Those counts describe the HIA
implementation, not the short-circuit access sequence of a compiled C helper.

Every supplied view must remain resident and readable, with stable contents,
throughout the call. The byte reader imposes no native alignment requirement.
Read-only views may share a physical allocation and overlap completely or
partially under the existing Disjoint contract. No public runtime pointer-alias
check is added or promised. Every byte of every input root remains unchanged.

The component covers the 16-byte x86-64 LP64 representation. Clock access,
timekeeping, timer management, usercopy, syscall routing, other architecture
layouts and default-runtime integration remain separate obligations. Full
Linux acceptance stays **HOLD**.

## Construction and dependency binding

The author verifies the complete Linux header and the unchanged ordinary
[Disjoint compiler lock](../compatibility/hia-link-disjoint-toolchain-lock.json).
It checks generated function, block and instruction counts against the locked
ordinary capacity limits.

The complete `dirent64_snapshot_word` function is extracted from pinned
[`src/linux_dirent64_batch.hepta`](../src/linux_dirent64_batch.hepta) and renamed
to `ltp_read_word_v1`. The ABI records both complete helper identities and an
exact inverse-renaming comparison. The reader uses eight bounded byte loads
for each field. Its instruction body is otherwise unchanged.

`--check` regenerates all three authored outputs in memory and requires exact
byte equality. `--write` checks all existing outputs for conflicts before
creating any missing output, accepts identical existing bytes and refuses
overwrites. The author neither emits machine code nor changes shared compiler
sources, toolchain locks, capacity limits or existing ABI files.

## Independent source controls

The parent-owned
[reference](../tests/linux_time64_predicates_v1_reference.py) decodes admitted
views with `struct.unpack('<qq')`. It is independent of the HIA author, the
byte-reading loop and HIA execution. The parent-owned
[corpus](../tests/linux_time64_predicates_v1_cases.py) exposes `selected_cases`,
`expected`, `clone_args`, `make_case` and `corpus_summary`; both exports have
`output_index=None`. Its vectors are deduplicated by export and complete input
bytes. Parent-owned model and exact-original-C-helper differential tests are
separate from this component's source execution.

Run the author and source checks from the repository root:

```sh
python3 -I -S -B tools/author_linux_time64_predicates_v1.py --check
python3 -I -S -B tests/test_author_linux_time64_predicates_v1.py --output /tmp/heptakernel-predicates-source-UNIQUE
```

The output path must be absolute and nonexistent. The source test creates it
with mode 0700. It imports the pinned existing `HiaText` interpreter from
[`test_author_linux_time64_values_v1.py`](../tests/test_author_linux_time64_values_v1.py)
without modifying that interpreter. Execution interprets the actual new HIA
source; it is not Python machine-code generation or native HIA execution.

The eleven source tests cover:

- Deterministic author output, complete inverse helper bytes and the actual
  public source/ABI parameter, effect and return declarations.
- Every independent corpus vector, unique complete input vectors, all return
  words and all input bytes before and after execution.
- 180 unreadable-view shape cases, including both view orders and mixed valid
  and invalid lengths. Any attempted byte read raises immediately.
- 525 additional full-width and noncanonical source observations, covering
  every one of the 128 field bits and distinct raw representations of equal
  durations.
- 36 complete-root observations using read-only windows on one physical
  bytearray, including complete aliasing, partial aliasing, disjoint windows
  and unaligned epoch views. Root bytes outside the views are also compared.
- 289 fixed-reader cases covering every byte value and varied offsets, with
  exact complete-root preservation and eight loads per invocation.
- 21 semantic mutants with explicit status or memory-admission witnesses,
  plus unknown-operation/function refusal, input-pin refusal, and author-output
  preflight and idempotence controls.

The mutants cover lost high field bits, ignored fields, OR in place of AND,
wrong field offsets and input roots, an invalid canonical-nanosecond restriction,
skipped or widened length checks, loads before shape admission, wrong epoch
zero and incorrect errno encoding. The early-read mutants deliberately retain
the correct errno result; load observations still detect the violated
admission contract. Every witness retains the complete mutated HIA source and
its input and expected/observed results. Mutants are interpreted only.

`report.json` records source input identities and modes, test results, complete
alias roots, unreadable-view controls and mutation observations.
`source-observations.jsonl.gz` retains every common-corpus observation.
`sources-before/` and `sources-after/` contain the complete enumerated source
bytes, including the independent reference, corpus and reused interpreter.
An audit hook denies compiler/process launches and native library calls, and
protects those repository inputs from writes. Source snapshots cover this
component's dependencies, not unrelated concurrent worktree edits.

These source checks establish no native object, compiler execution, dynamic
library execution, guest boot or whole-kernel integration result. The parent's
generic native campaign qualifies the frozen predicate and calendar inputs
separately and owns Make/CI/coverage integration and published evidence.
