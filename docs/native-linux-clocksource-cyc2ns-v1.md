# Supplied clocksource cycle-to-nanosecond values

This independent ordinary HIA component implements the value expression in Linux
`clocksource_cyc2ns` at commit
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. It takes supplied integers and writes
one result. It reads no clock, performs no scheduling or syscall operation, and
does not change the default runtime, shared native registry, compiler, gate or
boolean admission rules.

## Public contract

The sole export is `native_linux_clocksource_cyc2ns_v1`. Its three scalar
parameters and one mutable view consume five flattened register words under the
existing Disjoint profile.

| Parameter | Logical type | Meaning |
| --- | --- | --- |
| cycles | u64 | Complete supplied cycle word |
| raw_mult | u64 | Low 32 bits are the Linux u32 multiplier |
| raw_shift | u64 | Low 32 bits are the Linux u32 shift |
| output | mutbuf | Valid resident, exclusively owned byte view of exactly 8 bytes |

The metadata parameter codes are `[1, 1, 1, 7]`, result code is `1`, and
effects are `write,trap` (mask 12), under metadata contract 1. There are no
imports. The full source has one function, four blocks and 56 IR instructions.

Admission first checks the output extent. It then normalizes both u32 arguments
and rejects a normalized shift of 64 or greater. Every rejection returns
`-EINVAL` encoded in u64 and leaves the complete output root unchanged.
Only an admitted call computes and publishes:

```text
mult = raw_mult modulo 2^32
shift = raw_shift modulo 2^32
product = (cycles * mult) modulo 2^64
result_bits = product logically shifted right by shift
```

Success returns status zero and writes all eight result bytes in little-endian
order. The output holds the complete bit pattern of the selected Linux
`s64` return. For example, cycles=UINT64_MAX, mult=1, shift=0 succeeds with
eight FF bytes; its signed data interpretation is -1 and its status remains 0.
High bits of raw_mult and raw_shift are retained in the source observations and
ignored only by the specified u32 normalization. A raw shift of `2^32+63` is
therefore admitted as 63.

The fixed Linux C expression uses unsigned multiplication before shifting.
The wide product is reduced before the shift; saturation, signed shifting,
and shifting cycles before multiplication are different operations. The Linux
header recommends relative cycle deltas because larger inputs may overflow.
This helper preserves that defined unsigned wrap for every admitted input.
The wrapper's shift>=64 refusal bounds a C undefined-operation region; it is
not a claimed Linux return value for that region.

## Memory boundary

The mutable view must be valid and stable for the whole call and exclusively
owned under the unchanged Disjoint contract. Shape rejection does not provide
address validation. No user pointer, unmapping, concurrent mutation or partial
physical fault is modeled. Publication is eight ordinary byte stores after all
logical checks; it is not an atomic machine transaction.

All stores are in the final publish block. Their constant indexes are 0..7,
and each byte extraction uses a checked shift in 0,8,...,56. The public variable
shift is dominated by the less-than-64 guard. There are no loops or private
calls in the subject.

## Sources and derivation

The Linux lock contains the complete fixed `include/linux/clocksource.h`
and seven complete integer-type / word-size headers. It records the whole
`clocksource_cyc2ns` definition, not a detached formula. This is a semantic
and type selection, not a recursive kernel C compilation closure.

Thirteen immutable inputs bind that lock, the unchanged Disjoint profile lock,
two original compiler source text files, the complete ordinary time64 values
HIA as the mutable-byte syntax precedent, and the complete parent text
interpreter. Together with the nine component files, the declared source set
contains 22 regular files, all with mode 0644 in the isolated stage.

The bounded text interpreter is an explicit 21-edit derivation of
`tests/linux_clocksource_delta_v1_text.py` (Git
`898281b8e0fa1b658c305a270a4d57895ebd4b12`). The controls apply every edit
forward, reverse every edit, and compare the complete parent and candidate
files. The extension admits only the new exact signature/effects, the existing
unsigned operations, one mutable byte view, length, wrapping u8 conversion and
byte stores. It contains no eval, exec, project author import, subprocess,
ctypes, object loader or decoder. Cyclic control flow remains rejected.

The independent reference imports neither HIA, author nor interpreter. It uses
Python wide multiplication, modulo and integer division to calculate expected
bytes. The case generator contains inputs only.

## Source-only qualification plan

The prepared request runs 14 pure controls, subject to a separate source review.
The input corpus has 4,964 rows: 3,072 edge combinations spanning every legal
shift, 1,200 high32 aliases, 180 shape/admission combinations and 512 deterministic
raw-word inputs. Additional checks include 12 literal full-width goldens,
4,096 small integer-model combinations, ten mutations of actual HIA text and
three independent wrong-algorithm witnesses. Complete Python byte allocations
include both guards, preserve scalar words, and record every modeled byte store.

The three wrong algorithms are wide multiplication shifted before reduction,
arithmetic right shift of the wrapped signed product, and signed interpretation
of the u32 multiplier. Grammar, effects, operand types, read-only output objects
and out-of-domain Python scalar arguments are separately refused. These Python
interface refusals are not counted as native errno cases.

The audit request uses fresh Python `-I -S -B`, an explicit unused bytecode
prefix outside the source stage, a closed 22-file project read inventory and
execution-event refusals. Reports retain the complete source identities,
full-width integer observations, counterexamples, failures and process streams.
Its read inventory includes setup, source parsing/imports, function/control
reads and final source snapshots; it is not labeled a pure functional closure.

At preparation, no source control, HIA compiler, decoder, gate, subject load,
native call or guest has executed for this leaf. Future source-control results
must be recorded separately from this plan. Ordinary object qualification is a
later review decision. Full Linux acceptance remains HOLD.

## Files and invocation boundary

The author owns `src/linux_clocksource_cyc2ns_v1.hepta`, the ABI JSON and
the Linux lock JSON. Its `--write` mode creates missing outputs or checks
existing identical bytes; it refuses to overwrite a differing file. The
supplied candidate ABI and lock are reviewable before executing the author.

The precise preparation and control requests accompany the source packet.
They use an independent private root and fresh output directories outside it.
No Makefile, workflow or shared harness registration is part of this increment.
