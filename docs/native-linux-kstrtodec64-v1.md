# Native Linux scaled decimal conversion v1

This component implements the fixed Linux `kstrtoudec64` and `kstrtodec64` algorithms as ordinary HIA buffer adapters. The actual native campaign passes 4,505 correct cases and detects three separately compiled incorrect variants. Both saved replays pass 115 malformed-record controls and four execution-blocking probes.

The initial 22-file publication at `dde81f22bb9c10720e69dcb4d22ce198226e72f2` remains SOURCE_ONLY. This subsequent delivery adds the actual builds, native observations and saved replays. Full Linux acceptance remains HOLD; default-kernel adoption, guest execution and protected-page qualification are outside these observations.

## Interface and ownership

| HIA export | Parameters | Result |
| --- | --- | --- |
| `native_linux_kstrtoudec64_v1` | `captured:readbuf, raw_scale:u64, output:mutbuf` | `u64` status |
| `native_linux_kstrtodec64_v1` | `captured:readbuf, raw_scale:u64, output:mutbuf` | `u64` status |

Both exports use physical parameter kinds `[6, 1, 7]`, five machine words,
and effects `14` (`read,write,trap`). They have no external imports.
The input and output are complete, resident, stable host-owned views.
The output is exclusively mutable and physically disjoint from the input.

The output view must contain exactly eight bytes. The input view must
contain between one and 4,096 bytes, including a first NUL byte. Both view
lengths are admitted before any input byte load. A bounded preliminary
scan finds the first NUL before parsing. A missing NUL is an adapter
`EINVAL` refusal and the original C function is not eligible to run.

Every byte after the first NUL remains part of the complete retained input
root, but does not participate in parsing and is never loaded by this
HIA source. The preliminary scan is adapter admission; it does not claim
to reproduce the original C implementation's load order.

The full raw scale is retained at the ABI boundary and projected by
`raw_scale & 0xffffffff`, matching an unsigned 32-bit Linux scale.
Every projected value from zero through `UINT_MAX` is in the domain.
A scale greater than nineteen is not, by itself, a shape or syntax error.

## Return values and output publication

| Outcome | Returned u64 word | Output |
| --- | --- | --- |
| Success | `0` | Eight little-endian result bytes |
| Invalid shape, missing NUL or invalid grammar | `18446744073709551594` (`-EINVAL`) | Entire output unchanged |
| Accumulation, padding or signed range overflow | `18446744073709551582` (`-ERANGE`) | Entire output unchanged |

The unsigned function publishes the full u64 value. The signed function
publishes its two's-complement u64 bit pattern. Negative zero publishes zero.

The eight output byte stores occur only after every shape, grammar,
overflow and signed-range check succeeds. They are ordered ordinary byte
stores; this is not a hardware-atomic publication claim. There is no
fault-recovery, live user-pointer access, concurrent writer or ownership
transfer in this contract.

The actual C wrapper counts original-function entries from shape and
first-NUL admission, independently of a successful result. A syntactically invalid
or overflowing admitted string still enters the original C algorithm.
A shape or missing-NUL refusal does not.

## Decimal grammar and error priority

The unsigned form allows one optional plus sign. The signed form allows
one optional plus or minus sign. No whitespace, second sign, hexadecimal
prefix, exponent notation or locale-dependent decimal separator is accepted.
An optional decimal point separates the integer and fractional scans.
At most one final line-feed byte may precede the NUL.

Fractional digits beyond the projected scale are discarded, giving
truncation toward zero. A string needs at least one decimal digit:
an integer digit, a retained fractional digit, or a digit about to be
discarded. Consequently `".5"` at scale zero is accepted as zero, whereas
`"."`, an empty string and a lone sign are invalid.

The observable stages follow the fixed Linux implementation:

1. Parse the integer part and retain its sticky overflow indication.
2. Skip one optional decimal point.
3. Parse at most `scale` fractional digits, including the original
   second parse at the current stopping point when no decimal point occurs.
4. Require at least one decimal digit and discard remaining decimal digits.
5. Accept at most one final line feed and require the first NUL.
6. Scale a nonzero accumulator by any missing decimal places.
7. For the signed export, check the final sign-specific range.
8. Publish the eight output bytes.

Integer and retained-fraction overflow precede a later invalid trailing
character. A trailing-character error precedes overflow that would arise
only from final padding. Signed range checks occur after the unsigned
decimal parser completes.

The accumulator uses an explicit exact overflow test:
`acc > U64_MAX // 10`, or equality with a next digit greater than five.
Only a proven-safe multiply by ten and addition is retained as the value;
the overflow path stays sticky until its original parser stage ends.

For nonzero padding, a remaining scale greater than nineteen returns
`ERANGE`. Otherwise at most nineteen separately checked multiplications
by ten replace `acc * int_pow(10, remaining)`. Within this bounded
nonnegative domain, both compute the same exact product and reject exactly
the products greater than `U64_MAX`. A zero accumulator bypasses padding
and accepts even `UINT_MAX`. Small fractions can therefore be representable
at scales above nineteen.

## Fixed source and helper lineage

The complete upstream files are locked to
[gregkh/linux at 7595a62d45ee1a2297eafa5f2ef5d0a45142d84d](https://github.com/gregkh/linux/tree/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d).

The source lock retains thirteen original files beneath
`tests/linux_reference/kstrtodec64_v1_locked/`: the complete
`lib/kstrtox.c`, its private and public headers, `lib/test-kstrtox.c`,
the ctype implementation/header, args header, integer-power implementation,
overflow header, errno headers, math header and types header. The lock
records complete byte counts, SHA-256 and Git blob identities.
The source lock records unchanged original bytes. A separate host-reference
lock binds all 31 actual C compilation inputs.

The two bounded input helpers derive from the complete public
`src/linux_kstrtoull_v1.hepta` at HeptaKernel commit
`6a524085989e5029d0ada56cccd2310ae106eebe`, Git blob
`a87252559eed7a75df1cb85fc1a9c509abd03924`.
The full 14,965-byte parent source is retained in
`tests/fixtures/linux_kstrtodec64_v1/kstrtoull-parent.hepta.txt`.
Only the helper-name prefix changes. The author checks the complete
parent identity and exact derived helper text.

The correct HIA source is 31,865 bytes, SHA-256
`8c123c9869fba9f291caf900193a869c497721ab4f4112740d98f32b526397a3`.
Its five functions comprise two public adapters, one private decimal
converter and the two bounded input helpers. The source has 61 blocks,
176 assignment operations, eight stores and 61 terminators: 245
instructions under the definition “assignment, store or terminator.”
There are two static input-load sites and no output-load site.
The call graph has a source-level maximum depth of three. All four actual
builds have a 10,792-byte body peak and a 10,800-byte entry-inclusive peak
for both exports. The unchanged policy requires 36,496 bytes, below the
65,536-byte limit.

## Strict author and pure checks

`tools/author_linux_kstrtodec64_v1.py` fixes the complete correct template
and three exact single-line incorrect templates. It first requires complete
source-byte equality to one of those four choices, then checks the typed
function and block structure. The canonical ABI accepts only the correct
template. This binds every instruction, branch target, edge operand,
signature and effect to a declared template.

The secondary structural parser verifies function-wide unique definition
names, block-local typed operands, block entry types, edge arity and types,
complete termination, reachability, internal call types and effects, no
external calls and no recursive call cycle. It is a focused checker of
these complete templates, not a general unrestricted HIA verifier.

The fourteen malformed-source controls include a shape-guard bypass,
changed scale mask, fraction-loop boundary, signed limit, missing write
effect, bad entry arity, duplicate block parameter, block-parameter/SSA
collision, out-of-range output store index, missing final newline,
extra blank line, missing export function, duplicate profile line and
empty source. All were refused by the original source-stage author run.

The public pure check is:

```sh
python3 -I -S -B tools/author_linux_kstrtodec64_v1.py --check \
  --report /fresh/output/author-source-check.json
```

The report path must not exist. This command does not compile or load
the subject. The author writes initial generated artifacts with
`--write` only when those artifacts do not yet exist.

`tests/linux_kstrtodec64_v1_source_eval.py` is a separate pure Python
interpreter of the fixed typed HIA source. It consumes the independently
authored case/model API, retains complete input/output bytes and full raw
scales, and records the result plus input-load and output-store traces.
It forbids subprocess, fork/exec/spawn and ctypes library/call events.
Its observations are **source interpretations**, not machine-code or
original C observations. The command requires the independent catalog
and a new output directory:

```sh
python3 -I -S -B tests/linux_kstrtodec64_v1_source_eval.py \
  --output /fresh/output/source-eval
```

The source-stage author check passed. The actual source interpreter passed
4,505 ordinary cases and three incorrect-source witnesses, with complete
load/store traces. Its report SHA-256 is
`7339196db0030620e85f247fcb0e4323c1940073b48ceb8cac3f1365a503c241`.
These source interpretations are separate from the later native calls.

## Deliberately incorrect source witnesses

| Variant | One source change | Distinguishing input |
| --- | --- | --- |
| `drop-fraction` | Fraction loop never retains a digit | Unsigned `"1.5\\0"`, scale 1: correct 15, incorrect 10 |
| `retain-scale-high32` | Keep full raw scale instead of low 32 bits | Unsigned `"1\\0"`, raw scale `2^32 + 1`: correct 10, incorrect range refusal |
| `reject-int64-min` | Negative limit reduced by one | Signed `"-9223372036854775808\\0"`, scale 0: correct minimum signed value, incorrect range refusal |

All four complete sources were separately compiled and admitted. Each
incorrect variant was actually loaded and called on its independent witness
and produced the specified incorrect result. Complete source, object,
library, loaded-text bytes, events and output roots are retained.

## Workspace and evidence boundary

This work uses an explicitly documented independent fixed-input snapshot,
not a Git clone. Its initial shared baseline has 41 verified public files from
HeptaKernel commit `e9b680f0c96466f6cf9bde09fb5b20ea61105da3`;
the thirteen Linux originals have the separate upstream identity above.
The helper parent is separately bound to its later public commit.
No unverified untracked file is treated as a baseline input.

The workspace and original author run retain their actual launch,
authoritative terminal state and complete stdout/stderr observations.
The successful author report records zero compiler, library, native,
original C and guest calls. Historical inputs remain unchanged.
Full Linux acceptance and default-runtime adoption remain **HOLD**.

## Actual native qualification

Build preparation completed 50 fixed baseline inputs, including 27
qualification inputs and seven prelink data inputs. The native campaign
retains a complete 95-file source closure. All four builds pass the original
ABI, loaded-text and stack checks.

| Observation | Count |
| --- | ---: |
| Correct unsigned HIA cases | 2,263 |
| Correct signed HIA cases | 2,242 |
| Correct HIA calls | 4,505 |
| Incorrect HIA calls | 3 |
| All HIA calls | 4,508 |
| C-wrapper calls | 4,508 |
| C-getter calls | 4,508 |
| Observed original-algorithm entries | 4,436 |
| Aggregate HIA, wrapper and getter entries | 13,524 |
| Complete attempt/return events | 27,048 |
| Independent guarded allocations | 18,032 |

The aggregate entry count includes three different call kinds. Correct
cases contain 4,433 original C entries and 72 adapter refusals; the three
incorrect-HIA witnesses add three original C entries.

| Correct-case classification | Count |
| --- | ---: |
| Success | 731 |
| Integer overflow | 351 |
| Retained-fraction overflow | 256 |
| Padding overflow | 366 |
| Signed range overflow | 136 |
| Missing decimal digit | 1,052 |
| Invalid discarded tail | 1,541 |
| Refused input shape | 6 |
| Refused missing NUL | 6 |
| Refused output shape | 60 |

All 3,774 ordinary error/refusal returns preserve the complete output.
Every case has separate HIA and C input/output allocations, complete
before/after roots and at least 32 guard bytes on each side. All 64 pairs
of input/output alignment offsets from zero through seven occur.

The C wrapper initializes an aligned local value from the output root,
calls the unchanged parser once after admission, and unconditionally copies
the local value back. An original error-path output write would therefore
remain visible. The getter's low word records entry admission. Its upper
word is fixed at zero; it is not a WARN-request counter.

The actual `-MD` inventory contains 31 inputs: three complete original C
implementations, nine original headers, eighteen locked shims and the
wrapper. The command, dependency file, complete ELF and loaded text are
retained. There are 108 independently extracted original decimal test rows:
76 success and 32 failure rows. Their original predicates are tested;
the original kernel test module itself is not executed.

The correct build contains 25,539 text bytes and 672 metadata bytes.
Each of the four variants has two actual subject compilations and one gate
compilation: eight subject and four gate compilations in total. The native
campaign reuses the correct build and compiles the original C reference
once. Both exports retain body/entry/policy/limit values
10,792 / 10,800 / 36,496 / 65,536 bytes.

## Saved replay and preparation history

Both actual saved replays read 333 complete inputs, recompute four static
builds and eight export paths, reject 115 malformed records, and pass four
execution-blocking probes. Each admits only four pinned instruction-decoder
processes and records zero new compiler, HIA, C-wrapper, C-getter or
library-load calls.

| Report | Bytes | SHA-256 |
| --- | ---: | --- |
| Native | 132,962 | `8cfcae6cc632cf0d9bbc57d08ab98cbfb5e3817cb9aa45c0ae0c42987f011f3c` |
| Producer replay | 124,517 | `0f579576a7f795379c2a5252b58c42413fcd231ed36ea792beca3b66412a3b28` |
| Independent replay | 124,513 | `9c01730522bdc247b321244baa64d244a1bc44718884ba36218fb74219be3be5` |

Before compilation, preparation corrected two pure-check defects: a set
passed to JSON equality and an original-file list ordered differently from
its lock. Earlier complete harnesses and the actual failed preparation
remain retained. HIA, author, ABI, source lock and original C bytes did not
change. The earlier wrapper that obscured possible error-path output writes
is also retained; its replacement was frozen before compilation and native
execution. The 50-input preflight retains its first count-reporting failure
and its later passing report.

## Public build and saved replay

Supply qualified compiler paths and fresh output directories.

```sh
make -f tools/linux_kstrtodec64_v1.mk build-native-linux-kstrtodec64-v1 \
  PYTHON=/usr/bin/python3.14 \
  HIA_CORE_COMPILER="$CORE_COMPILER" \
  HIA_DISJOINT_COMPILER_DIR="$DISJOINT_PROFILE" \
  KSTRTODEC64_BUILD_OUTPUT="$FRESH_BUILD"

make -f tools/linux_kstrtodec64_v1.mk native-linux-kstrtodec64-v1 \
  PYTHON=/usr/bin/python3.14 \
  HIA_CORE_COMPILER="$CORE_COMPILER" \
  HIA_DISJOINT_COMPILER_DIR="$DISJOINT_PROFILE" \
  KSTRTODEC64_BUILD_REPORT="$FRESH_BUILD/report.json" \
  KSTRTODEC64_OUTPUT="$FRESH_NATIVE"

make -f tools/linux_kstrtodec64_v1.mk verify-native-linux-kstrtodec64-v1 \
  PYTHON=/usr/bin/python3.14 \
  KSTRTODEC64_SAVED_REPORT="$FRESH_NATIVE/report.json" \
  KSTRTODEC64_REPLAY_OUTPUT="$FRESH_REPLAY"
```

The saved reader binds the original full source and artifact paths. Guest
execution, default-kernel integration and protected-page observations remain
unqualified for this component.
