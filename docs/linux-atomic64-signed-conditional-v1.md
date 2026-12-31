# Native signed conditional atomic64 helpers

`src/linux_atomic64_signed_conditional_v1.hepta` implements three functions
from the locked Linux generic atomic64 fallback. The native test extracts
their unchanged definitions from the complete original header, compiles them
with `-fwrapv`, and compares them with the actual HIA shared library.

| Export | Original function | HIA return |
| --- | --- | --- |
| `f0(slot)` | `raw_atomic64_dec_if_positive` | All 64 bits of the signed result |
| `f1(slot)` | `raw_atomic64_inc_unless_negative` | `u64` zero or one |
| `f2(slot)` | `raw_atomic64_dec_unless_positive` | `u64` zero or one |

## Semantics and owner contract

The caller supplies a live, mapped, writable, eight-byte-aligned atomic64
word in ordinary coherent memory and controls its lifetime. Concurrent
accesses must use an appropriate atomic protocol. A raw address does not
itself establish ownership, mapping, lifetime or device-memory authority.
The qualification uses only the process's own guarded allocations.

`f0` computes wrapping `old - 1`, tests the sign of that result, stores it
when nonnegative, and returns the calculated value in either case. Thus the
original fallback permits `LLONG_MIN` to become `LLONG_MAX` under wrapping
signed arithmetic. No result bits are reserved as an error sentinel.

`f1` increments a nonnegative old value. `f2` decrements a zero or negative
old value. Both report whether they updated. The following table uses signed
notation; the HIA ABI carries raw 64-bit words.

| Initial value | `f0`: result, final | `f1`: result, final | `f2`: result, final |
| --- | --- | --- | --- |
| `0` | `-1, 0` | `1, 1` | `1, -1` |
| `1` | `0, 0` | `1, 2` | `0, 1` |
| `-1` | `-2, -1` | `0, -1` | `1, -2` |
| `LLONG_MAX` | `LLONG_MAX-1, LLONG_MAX-1` | `1, LLONG_MIN` | `0, LLONG_MAX` |
| `LLONG_MIN` | `LLONG_MAX, LLONG_MAX` | `0, LLONG_MIN` | `1, LLONG_MAX` |

Each helper observes the word through a no-change locked compare-and-exchange.
After a failed update it reuses the actual observed word and recomputes the
predicate. The initial locked observation gives stronger ordering on a
suppressed update than the fallback's relaxed read. This qualification covers
native word values and concurrent updates. It does not claim a memory-order
litmus or a general progress proof for every schedule.

## Original source and reusable transport

The complete original header remains at
`tests/linux_reference/atomic64_unless_v1_locked/atomic-arch-fallback.h`,
including its notices. It is 129,321 bytes, SHA-256
`df526d6b93b043fb2a25296d82b0c4e4187ef8ddeb4d6789897989f7ad7ed6d0`,
from locked Linux commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`.

| Unchanged definition | Bytes | SHA-256 |
| --- | ---: | --- |
| `raw_atomic64_dec_if_positive` | 330 | `fd01c8e69755e56c65fd5efb8ec3493371d3bb41803ff97d3680555b46edc720` |
| `raw_atomic64_inc_unless_negative` | 331 | `53a40936f822db03dd76f1ee4ff5a6068f4603e4e2d8d14388ec7ec35fa558a1` |
| `raw_atomic64_dec_unless_positive` | 331 | `236d9329440b2d4d95ff61d60802557309da50b470bf5129e8b1dc5a62be74c0` |

The test reuses the scalar C declarations, atomic transport, guarded
allocation and identity helpers in `tests/test_linux_atomic64_unless_v1.py`,
pinned to `01a186b985d098970ddcee68487e17bde56f32101b1ba30c0dc9a1c3d92ac9f1`.
A Python value model is an additional check; the unchanged original C is
compiled and executed independently.

## Repeatable entry points

The build entry calls the complete original
`bootstrap_hia_kernel.validate_compiler` on the supplied qualification
directory. It saves actual compiler stdin, compiles twice with empty `PATH`,
requires identical ELF objects, rejects undefined symbols, checks six locked
compare-and-exchange sites, and links with `--no-undefined` and a
non-executable stack. All command streams are retained.

Use fresh output directories:

```sh
python3 -I -S -B tests/test_linux_atomic64_signed_conditional_v1.py \
  --source-only --output /tmp/atomic64-signed-source

python3 -I -S -B tools/build_linux_atomic64_signed_conditional_v1.py \
  --compiler-dir /path/to/qualified/kernel \
  --output /tmp/atomic64-signed-native/build

python3 -I -S -B tests/test_linux_atomic64_signed_conditional_v1.py \
  --library /tmp/atomic64-signed-native/build/linux-atomic64-signed-conditional.so \
  --output /tmp/atomic64-signed-native/native
```

`tools/linux_atomic64_signed_conditional_v1.mk` exposes
`check-linux-atomic64-signed-conditional-v1` and
`native-linux-atomic64-signed-conditional-v1`, using
`HIA_ATOMIC64_SIGNED_SOURCE_OUTPUT`, `HIA_ATOMIC64_SIGNED_COMPILER_DIR` and
`HIA_ATOMIC64_SIGNED_NATIVE_OUTPUT`. Source-only checks execute no compiler
or native subject. The test rejects `-O` and `-OO` before creating output.

## Actual native campaign: 2026-12-31

The independent ai395 work directory was
`/home/qq/heptakernel-a10c-atomic64-signed-work`. Formal job
`1a2cb9a78f2-13a23-3537` completed with exit code zero, using the fully
admitted kernel compiler
`b19fe9a9388a8f1fee38dda4549a7728ec88265d6cc51a571737afeb7e190a78`.

| Component | Bytes | SHA-256 |
| --- | ---: | --- |
| HIA source | 2,916 | `505777172189c20980c37aa8aa3428e358940196543a30defceb8defaf486b0e` |
| Native test | 17,038 | `777d3ddbabc3e9d81ee783d2060bec66297abca74aede7c8264f7bbfcb362d04` |
| Build entry | 8,056 | `bf584432dd7134435b26acbcd374e7d45b46ad68537e650ac5484ff4be2b8d92` |
| HIA object | 2,736 | `d268870b9351bab9a285a808a23775d75064c662ea56089abd7f48b01f356cca` |
| Shared library | 13,152 | `1e32207263cc79fe9c3e75f4601923b195f308a0720724e90288019a3d763e85` |
| Each `.text` section | 2,027 | `e4beac85e1e40d586b8231e8ec7fd0fcc436b81918fedf722ee6129bf616d10c` |

Both native compilations produced identical objects. Independent GNU
`objcopy` readbacks found byte-identical object and library `.text`. Retained
`nm` outputs show exactly `f0`, `f1` and `f2` as exported text symbols.

Each implementation completed **2,544 sequential and 2,688 concurrent
calls**, or **5,232 calls per side**: **10,464 successful native calls**
across HIA and original C. Each export has 848 sequential calls. These cover
sixteen boundaries, every single-bit word and its complement, seeded random
words, and 576 calls retaining each implementation's own preceding state.
Sequential observations include four wrapping-boundary updates per export,
369 negative C returns and 745 HIA returns above `UINT32_MAX`.

Five eight-thread campaigns make 512 calls per side for each row:

| Campaign | Required observed result |
| --- | --- |
| `f0` from `257` | Final zero; results `0..256` exactly once, plus 255 suppressed `-1` returns |
| `f0` from `LLONG_MIN` | 512 unique descending results; final `LLONG_MAX - 511` |
| `f1` from `LLONG_MAX - 127` | 128 updates, 384 refusals, final `LLONG_MIN` |
| `f2` from `LLONG_MIN + 127` | 128 updates, 384 refusals, final `LLONG_MAX` |
| `f2` from zero | 512 updates, final `-512` |

Another 64 two-thread races per side mix `f0` and `f1`, starting alternately
at zero and `LLONG_MIN`. Every outcome matched an allowed complete serial
order. The evidence retains actual per-thread return values and mixed-race
outcomes. No exact CAS retry count or schedule distribution is inferred.
Barriers and joins have deadlines, and the native worker has an outer
90-second timeout. Guard words surround every tested atomic value.

## Retained failures and negative controls

The first source was actually rejected: `formal-r1/build/compile-0` exited
two with empty captured stdout and stderr. It made one compiler invocation
and no native calls. Its duplicate SSA names crossed block boundaries. The
pinned compiler's
[`parse_function` and `define`](https://github.com/TrillionniumFoundation/Hepta/blob/565ee9bb13c06e6aaf748611747617379b76c4c2/tools/generate_hia_selfhost.py)
keep definition tables for the entire function. The correction renamed SSA
identifiers while preserving operations, constants, predicates and CFG
edges. The initial stdin, frozen sources and failure streams remain intact.

Job `1a2cb9bff2f-13a23-3575` compiled each intentionally wrong HIA variant
twice, linked it and ran the same native reference oracle:

| Wrong implementation | Actual counterexample |
| --- | --- |
| Gate `f0` on the old value being strictly positive | At `LLONG_MIN`, leaves the word unchanged while the original fallback writes `LLONG_MAX` |
| Make `f2` refuse zero | At zero, returns zero while the original fallback returns true and writes `-1` |

Both native workers exited one with assertion failures, without timeout or
signal. Their completed call counts remain unknown and explicitly marked
`native_subject_call_count_known=false`; no counts are inferred from the
failure's loop position.

The final driver's real `-O` and `-OO` refusals also passed. Supplying an
owned non-executable file as `--cc` caused an actual launch `PermissionError`:
one compiler attempt, zero compiler executions, zero native calls, and
uncaptured child streams were recorded accurately.

This batch has seven actual HIA compiler invocations: one rejected draft,
two correct-source compilations, and four incorrect-source compilations.

## Evidence and integration scope

The archive and adjacent index under
`validation/linux-atomic64-signed-conditional-native-v1-20261231/` retain
source snapshots, the original full header, qualification identities, exact
compile stdin and outputs, objects, libraries, disassembly, symbol lists,
raw `.text` readbacks, original C translation units, worker streams,
negative controls and experiment drivers. Archive readback checks names,
bytes, modes and digests against the index.

This closes the standalone value and bounded native-concurrency
qualification of these three fallback helpers. No guest ran and no default
runtime consumer was installed. Existing byte-count COW owners and VFS
multi-field transactions retain their own ABI and ownership contracts.
`full_linux_acceptance` remains `HOLD`.
