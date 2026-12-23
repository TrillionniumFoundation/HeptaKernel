# Supplied-HZ jiffies64 unit conversion in HIA

## Implemented behavior

The module exports `native_linux_jiffies64_to_nsecs_hz_v1` and
`native_linux_jiffies64_to_msecs_hz_v1`. Both accept the complete raw u64
tick count, a raw u64 HZ carrier and one writable eight-byte output view.
The HZ profile is its low 32 bits; profiles 12 through 12287 are admitted.

For unit U equal to 1,000,000,000 or 1,000, let g = gcd(U,HZ), N = U/g
and D = HZ/g. The result is

```text
((ticks * N) modulo 2^64) // D
```

The multiply wraps before unsigned floor division. A direct Linux integer
multiplier is the D=1 case. The milliseconds interface preserves all 64
result bits; at HZ=1000 its result equals the original tick word.

The exact output length and HZ range are checked before GCD, division or
stores. A refusal returns the raw u64 representation of -EINVAL,
`18446744073709551594`, and leaves the complete output allocation unchanged.
Success computes the result first and then writes eight little-endian bytes.

## Fixed source and implementation

The reference is Linux commit
[7595a62d45ee1a2297eafa5f2ef5d0a45142d84d](https://github.com/torvalds/linux/tree/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d).
The source lock retains 16 complete Linux files, including both functions in
`kernel/time/time.c`, the complete `kernel/time/timeconst.bc` generator,
the admitted HZ selection, LP64 types and unsigned division definitions.

The HIA has five functions, 25 blocks and 131 IR instructions. A positive
binary GCD supplies the reduced constants; a 64-round unsigned divider is
inherited from the prior nsecs-to-jiffies HIA by private-symbol renaming.
The complete HIA, ABI and Linux source lock are reproduced by the author
from 19 pinned inputs. The public ABI uses four flattened argument words,
result code 1 and effects 12. Its two-record metadata size of 672 bytes is
an uncompiled expectation at this source checkpoint.

## Actual source qualification

The [original source report](../validation/native-linux-jiffies64-to-units-hz-v1-20261223/source-r1/report.json) records **24 passing
tests, zero failures and zero errors**, from one isolated source campaign.
All 29 staged files preserve their complete bytes and modes; 28 files are
actually read by imports/tests, while the original draft note is retained
only in the full snapshots. Exactly five project Python modules are loaded.

The campaign covers all 27,122 original corpus cases, including every one
of the 12,276 admitted profiles for each export, 36 fixed literal goldens
at eight offsets, low32 HZ aliases, whole-allocation refusal checks,
complete GCD transitions and all 64 divider rounds. The independent
prime-factor check confirms the reduced constants across every profile.

The seven original JSONL streams retain 27,122 corpus observations,
288 literal observations, 25,059 property records, 70 GCD traces,
61 divider traces, 23 semantic mutant witnesses and 36 parser/refusal
records. Their complete original bytes and identities are recorded in the
report. The actual typed interpreter records 28,104 attempts and 28,093
returns; the difference is the eight explicit fuel refusals and three
deliberately nonterminating mutant witnesses. It executes 90,049,856
interpreted instructions. These are source-interpreter measurements.

The independent integer model and cases do not import the HIA interpreter
or author. The interpreter's 11 complete edits invert to its immediate
parent. The full author derivation, root review and independent source and
auditor reviews are retained with the original process records.

## Integration status

Native corpus adaptation, shared runner/Make/CI registration, object
qualification and actual host execution are subsequent acceptance steps.
This source campaign performs no compiler, decoder, gate, subject load,
native call or guest execution. The configured-kernel caller must supply
its actual HZ; live counter ownership, timekeeping state, timer delivery,
clock syscalls and default-runtime integration remain open.
