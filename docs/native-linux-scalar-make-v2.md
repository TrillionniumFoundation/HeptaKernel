# Original-C scalar qualification through Make

The root Makefile and `tools/linux_scalar_native_v2.mk` expose complete scalar
qualification and saved-observation replay through the same recipes.

| Component | Complete qualification | Saved replay |
| --- | --- | --- |
| [Reciprocal scale](native-linux-reciprocal-scale-v2.md) | `qualify-linux-reciprocal-scale-v2` | `replay-linux-reciprocal-scale-v2` |
| [Integer square roots](native-linux-int-sqrt-v2.md) | `qualify-linux-int-sqrt-v2` | `replay-linux-int-sqrt-v2` |
| [Software population count](native-linux-hweight-v2.md) | `qualify-linux-hweight-v2` | `replay-linux-hweight-v2` |
| [Greatest common divisor](native-linux-gcd-v2.md) | `qualify-linux-gcd-v2` | `replay-linux-gcd-v2` |
| [Least common multiple](native-linux-lcm-v2.md) | `qualify-linux-lcm-v2` | `replay-linux-lcm-v2` |

## Complete qualification

Supply the already qualified Core compiler and disjoint compiler directory,
then select a fresh component output. The parent output may already exist;
the component directory must be absent so an earlier attempt remains intact.

```sh
LC_ALL=C LANG=C make qualify-linux-reciprocal-scale-v2 \
  HIA_SCALAR_CORE_COMPILER=/absolute/qualified/core \
  HIA_SCALAR_DISJOINT_DIR=/absolute/qualified/disjoint \
  HIA_SCALAR_NATIVE_WORK=/absolute/fresh/scalar-campaigns
```

The target checks the source author, complete case catalog and original-C
provenance, then runs the original build, native campaign and audited saved
replay in sequence. `qualify-linux-scalar-v2` selects every component in the
table. `HIA_SCALAR_NATIVE_PYTHON` defaults to `/usr/bin/python3`; every Python
entry uses `-I -S -B`. Add `-f tools/linux_scalar_native_v2.mk` to select the
same target directly from the fragment.

The reciprocal-scale campaign preserves the original 527-byte HIA source and
all 8,097 existing labeled raw-u64 argument pairs, including repeated stimuli.
It compares actual unsigned-int32 C parameters and returns with the full HIA
u64 result. Eight compiled incorrect variants make 8,105 calls per side in
total. The deliberately incorrect shift31 result retains all 8,589,934,588
units of its u64 value; the original C result remains separately typed.

The integer-square-root campaign preserves both original HIA exports and
all 15,362 existing labeled inputs. Each HIA call receives one raw u64.
The 32-bit selected domain uses an actual unsigned-int32 C argument and
LP64 unsigned-long64 return; the full 64-bit domain uses the original
u64 argument and u32 return. Eight compiled incorrect modules make
15,370 calls per side in total, including a complete wrong HIA return
of 4,294,967,296. Both exports in every module pass the unchanged stack
policy, with a maximum requirement of 7,792 / 65,536 bytes.

The software-population-count campaign preserves the original 5,304-byte HIA
and all 79,700 labeled raw-u64 inputs across four exports. The original C
8/16/32 entries retain unsigned-int32 arguments and results; the 64 entry
retains its original unsigned-long-long64 argument and LP64 unsigned-long64
result. Twenty-five actual incorrect modules bring each side to 79,725
calls, including a full wrong HIA result of 4,294,967,296. All 104 export
stack proofs pass, maximum 7,744 / 65,536 bytes. The selected software
profile uses BITS_PER_LONG=64 with the fast-multiplier branch disabled.

The greatest-common-divisor campaign preserves the 6,487-byte HIA and all
14,880 labeled raw-u64 pairs. Both actual C profiles take two unsigned-long64
arguments and return unsigned-long64; numeric32 inputs are selected at the
call boundary. The complete fallback uses CONFIG_CPU_NO_EFFICIENT_FFS=1.
Thirty-three compiled incorrect subjects bring each side to 14,913 calls,
including the full wrong HIA value 4,294,967,296. All 68 export stack proofs
pass, maximum 10,000 / 65,536 bytes. The initial compiler rejection and
its exact unreachable-block fixture adaptation remain in the evidence.

The least-common-multiple campaign preserves the 12,355-byte HIA, four
exports and all 29,760 labeled raw-u64 pairs. All four original C bridges
take two unsigned-long64 values and retain full unsigned-long64 returns.
Numeric32 inputs are selected before the C call, and the HIA result is
checked against the low 32 bits of that complete C result. The 5,554
correct numeric32 rows whose full C result differs remain explicit.
Forty-three compiled incorrect subjects bring each side to 29,803 calls.
Every full HIA return remains observable. All 176 export stack proofs
pass, with a maximum of 15,232 / 65,536 bytes.

## Saved observations

Point replay at the original native report and a fresh replay directory:

```sh
LC_ALL=C LANG=C make replay-linux-reciprocal-scale-v2 \
  HIA_SCALAR_REPLAY_REPORT=/absolute/original/native/report.json \
  HIA_SCALAR_REPLAY_WORK=/absolute/fresh/scalar-replay
```

The original reports bind absolute paths, full argument arrays, compiler and
library identities, and the unchanged source closure. Preserve those paths
when restoring retained evidence. Replay loads no subject library, compiles
no subject and invokes no HIA or original-C target. It permits and records
eighteen original static decoder subprocesses across nine modules for each
reciprocal-scale or integer-square-root campaign, and fifty-two decodes
across twenty-six modules for software population count. Greatest-common-divisor
replay permits sixty-eight static decodes across thirty-four modules. Least-common-multiple
replay permits eighty-eight static decodes across forty-four modules. The
complete native campaign and independent archive review are retained in the
[component evidence](../validation/native-linux-reciprocal-scale-v2-20261230/README.md).
The [Make entry evidence](../validation/native-linux-reciprocal-scale-entry-v2-20261230/README.md)
retains all four root/fragment command routes and an actual root-Make saved replay.

The [integer-square-root component evidence](../validation/native-linux-int-sqrt-v2-20261230/README.md)
retains its complete original-C qualification and independent readers.
Its [Make entry evidence](../validation/native-linux-int-sqrt-entry-v2-20261230/README.md) records the
four root/fragment routes and an actual audited root-Make saved replay.

The [software-population-count evidence](../validation/native-linux-hweight-v2-20261230/README.md)
retains the complete original-C campaign and both actual 8/16-bit selected
domains. Its [Make entry evidence](../validation/native-linux-hweight-entry-v2-20261230/README.md)
records root/fragment routes and the actual audited root-Make saved replay.

The [greatest-common-divisor evidence](../validation/native-linux-gcd-v2-20261230/README.md) retains
the complete original-C campaign and its initial rejected fixture. The
[Make entry evidence](../validation/native-linux-gcd-entry-v2-20261230/README.md) records root/fragment routes,
the combined four-component route and the actual audited saved replay.

The [least-common-multiple evidence](../validation/native-linux-lcm-v2-20261230/README.md) retains
the complete original-C campaign and full-width observations. Its
[Make entry evidence](../validation/native-linux-lcm-entry-v2-20261230/README.md) records four individual
root/fragment routes, the combined five-component route and audited replay.

These scalar entries qualify the named component. The production default,
guest integration and whole-Linux acceptance retain their separate gates.
