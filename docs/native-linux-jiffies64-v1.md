# Linux jiffies64 supplied-value comparisons

This module implements five supplied-value predicates from Linux
`include/linux/jiffies.h` at commit
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. It compares values that the caller
already holds. It does not acquire jiffies, read a clock, convert HZ, install
timers, sleep, or route a syscall.

The source is `src/linux_jiffies64_v1.hepta`. Its ABI is
`compatibility/native-linux-jiffies64-v1-abi.json`, and the complete three
upstream inputs are retained under `tests/linux_reference/jiffies64_locked/`
with their byte, SHA-256 and Git identities in the separate Linux source lock.

## Public scalar contract

| HIA export | Supplied arguments | Result |
| --- | --- | --- |
| `native_linux_time_after64_v1` | `a:u64,b:u64` | `bool` |
| `native_linux_time_before64_v1` | `a:u64,b:u64` | `bool` |
| `native_linux_time_after_eq64_v1` | `a:u64,b:u64` | `bool` |
| `native_linux_time_before_eq64_v1` | `a:u64,b:u64` | `bool` |
| `native_linux_time_in_range64_v1` | `a:u64,b:u64,c:u64` | `bool` |

Every export has `effects()`, no imports and no buffer root. The original
metadata codes are `u64=1` and `bool=5`; each argument occupies one scalar
register word. The returned logical truth is canonical 0 or 1. Linux defines
macros, rather than an external function ABI, so this is their truth value
expressed through the existing HIA scalar ABI.

The selected existing profile is `hepta.hia.program.disjoint.v1`. Its pinned
lock explicitly permits zero to six scalar/view parameters and a scalar result.
The original Views `view_parameter`, `view_signature` and
`view_export_wrapper` admit scalar-only signatures; Subviews retains that ABI
in mode 5; Disjoint retains mode 5 without changing these signature rules.
No view is required.

There are existing public zero-effect scalar fixtures in
`tests/hia_link_scalar_support.py` and scalar-only/zero-parameter public
qualification cases in `tests/test_hia_link_views.py`. These and the locked
compiler contract justify the source profile selection. They are not a claim
that this new module has been compiled or called natively. The subsequent
[native qualification](native-linux-jiffies64-native.md) supplies that separate
evidence: two identical objects and 7,488 actual calls, with complete result-word
observation and execution-free saved replay.

Static profile sources read for this decision:

- Disjoint lock Git `a4b8a2a59ba99c11187cd93c8b0ca402088cd28f`.
- Scalar overlay Git `6fff5b8c428dc19e03d46b1f9bcfbc885e651275`.
- Views overlay Git `3b0ec64518bfa5b52eeb11fd8fafe14bad0728db`.
- Subviews overlay Git `3410d72ab0ab5e41f813cf7e7cd10bc497673308`.
- Disjoint overlay Git `53524b17d126dce551c69d81f4610210a2629d6a`.
- At the original Hepta authoring commit `f33d8da316de8fdf27b504371f1a5310997ff548`,
  `tools/generate_hia_selfhost.py` Git
  `5a509c2592420c6fcb869be2dc41da2e1630a419` defines the scalar codes and
  normalizes the bool result to one bit.

## Exact wrap semantics

Let `M=2^64`, `H=2^63` and `D=(a-b) mod M`. The fixed Linux macros have
the following complete-domain behavior.

| Predicate | Equivalent ring condition |
| --- | --- |
| `time_after64(a,b)` | `1 <= D <= H` |
| `time_before64(a,b)` | `D >= H` |
| `time_after_eq64(a,b)` | `D < H` |
| `time_before_eq64(a,b)` | `D == 0 or D > H` |
| `time_in_range64(a,b,c)` | `time_after_eq64(a,b) && time_before_eq64(a,c)` |

The HIA computes unsigned wrapping differences and tests their high bit.
This is the two's-complement signed interpretation used by the pinned Linux
`__s64` casts. No saturating arithmetic is introduced.

At equality, the strict predicates are false and both inclusive predicates
are true. At exactly half a cycle, both strict predicates are true and both
inclusive predicates are false. In particular, `after_eq` is not globally
equivalent to `after || equal`. Ordinary chronological ordering requires
separations strictly smaller than half the counter period.

The globally valid complements are `after == !before_eq` and
`before == !after_eq`; all five predicates are invariant under adding the
same value modulo `M` to every argument. Transitivity is tested only inside
a window shorter than `H`.

For a range with forward span `(c-b) mod M < H`, the range predicate is
equivalent to `(a-b) mod M <= (c-b) mod M`. That convenient form is not used
for arbitrary ranges. A half-period range excludes both endpoints under the
actual macro conjunction. For example, `time_in_range64(0,0,H+1)` is false,
while `time_in_range64(2,0,H+1)` is true.

These edge results are retained as Linux behavior. They are not repaired into
an ordinary total order or interpreted as invalid-input errno returns.

## Source and independent models

`tools/author_linux_jiffies64_v1.py` binds the complete upstream jiffies,
typecheck and 64-bit-type headers, plus the existing Disjoint lock. It extracts
the five exact macro definitions, checks the scalar contract and produces the
whole deterministic HIA source, ABI and Linux source lock. The module contains
five functions, five blocks and 23 HIA instructions.

`tests/linux_jiffies64_v1_reference.py` is an independent circular-distance
model. It does not call the HIA author or interpreter. The fixtures use all
16 selected full-width boundary values, seeded full-width pairs/triples and
explicit half-period cases, totalling 7,488 named golden observations.

The model controls compare this ring model with a direct signed-cast reading
of the pinned C expressions, exhaustive 8-bit pairs and 4-bit triples, full-width
translation, complement/duality properties and bounded chronological windows.
Reduced-width checks validate the general wrap identity; they do not substitute
for the full-width HIA cases.

`tests/test_author_linux_jiffies64_v1.py` interprets the actual generated HIA
text using a small whitelist of scalar operations. It compares all goldens
and retains eleven concrete wrong-source counterexamples, including swapped
subtraction, a 32-bit threshold/truncation, a changed half-period boundary and
an incorrect range disjunction. It also rejects pin, ABI and source-inventory
drift. Its interpreter is not the compiler, a decoder, or a native executor.

The Python model rejects noninteger, bool-valued, out-of-range and wrong-arity
arguments as model API errors. This does not add an errno path to the HIA
module, whose supplied-value domain is already the full typed `u64` domain.

## Reproduce source checks

Only the explicit 13-file input set is used; no whole-checkout recursive
snapshot or compiler discovery is required. Run from the repository:

```sh
python3 -I -S -B tools/author_linux_jiffies64_v1.py --check
python3 -I -S -B tests/test_linux_jiffies64_v1_models.py
python3 -I -S -B tests/test_author_linux_jiffies64_v1.py \
  --output /absolute/fresh/path/outside/the/checkout
```

To author the three generated files in a new candidate tree, use
`--write` instead of `--check`. The author refuses to replace any existing
different generated file; retain previous cohorts and use a fresh tree for a
revision.

All source/model evidence must retain exact input bytes and modes, commands,
complete stdout/stderr and authoritative exit results. An interpreter or model
PASS grants no compiler, ELF, stack, native, clock/syscall or default-runtime
credit. Future ordinary qualification must use the unmodified original compiler
lock and independent actual scalar observations. The subsequent
[native evidence capsule](../validation/linux-jiffies64-native-20261223/README.md)
records the completed ordinary qualification without changing this source ABI.
