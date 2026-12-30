# Original-C native qualification of reciprocal_scale

This version qualifies the existing scalar HIA `reciprocal_scale` export using the
original qualified HIA tools and a fresh compiled original-Linux C reference. The
527-byte `src/linux_reciprocal_scale_v1.hepta` is preserved byte for byte. Its
original author, independent oracle, source corpus and historical qualification
files are also preserved. New version-2 authoring, reference, native and evidence
files bind those existing inputs explicitly.

The frozen plan contains all 8,097 original labeled cases in their original order,
including repeated raw stimuli, followed by eight declared wrong-subject witnesses.
It therefore plans 8,105 actual HIA calls and 8,105 actual original-C calls. A run is
qualified only by successful original-tool build, isolated native-worker execution,
complete saved-record verification and audited saved replay. This document describes
that contract; terminal counts and evidence belong to the resulting reports.

Default runtime integration remains false and full Linux acceptance remains
`HOLD`. This component does not qualify `reciprocal_value`, `reciprocal_value_adv`,
`reciprocal_divide`, a guest kernel or an entire mathematics subsystem.

## Preserved function and exact scalar domain

The sole public HIA export remains:

```text
native_linux_reciprocal_scale_v1(left: u64, right: u64) -> u64
```

The public metadata uses two scalar parameter words, result `u64`, and effects 8
for the existing checked shift. The complete source has one function, one block
and seven instructions. It has no captured memory argument, output buffer or
retained mutable state. Its source identity is 527 bytes, SHA-256
`05e254a49637f1eb7ac9e7182d61966a12040f3743bb66014935face63c9c14c`.

Both full unsigned 64-bit HIA argument words are retained in the observation and
FFI journals. The original HIA masks each to its low 32 bits before multiplying.
Its mathematical value is:

```text
floor((low32(left) * low32(right)) / 2^32)
```

The original C function takes two actual `u32` values and returns an actual `u32`.
The bridge uses `ctypes.c_uint32` for both arguments and for the result. It converts
each raw argument independently at that boundary and journals the two normalized
words actually supplied to C. The actual Python return is an integer; it is not
reinterpreted as a Boolean or signed error code.

The maximum normalized product is 18,446,744,065,119,617,025, below `2^64`. The
existing HIA wrapping multiplication is therefore exact for the correct normalized
function. The result lies between zero and 4,294,967,294. A zero left value or zero
endpoint returns zero. For a positive endpoint, the result is strictly below that
endpoint. Values such as 4,294,967,294 remain unsigned data and must not become
signed `-2`.

The eight wrong subjects also use a `u64` HIA return. In particular, shifting the
maximum normalized product by 31 yields 8,589,934,588. The harness records and
compares that complete wrong-subject result; it does not truncate it to the C
result width or reject it merely for exceeding `UINT32_MAX`. Original C still runs
the unchanged correct function for every wrong-subject witness.

## Complete original corpus

The new catalog maps every existing row from
`tests/linux_reciprocal_scale_native_cases.py` to the same label, entry and two raw
arguments. It preserves every occurrence and the original sequence. The source
checker pins both that adapter and the older corpus/oracle inputs. The native
verifier checks the complete ordered adapted-row digest, all 8,097 distinct labels,
the original complete-row digest and the exact original source-file identity.
Those are separately named content identities; a corpus-content digest is never
substituted for the digest of the Python source file.

| Original group | Rows | Coverage |
| --- | ---: | --- |
| Boundary pairs | 256 | Sixteen selected values in both positions |
| High-six-bit grid | 4,096 | All selected Cartesian pairs scaled by `2^26` |
| Power neighbors | 480 | Neighbors of 32 powers across selected endpoints |
| Threshold neighbors | 193 | Quotient boundaries and immediate neighbors |
| Full raw `u64` pairs | 2,048 | Deterministic raw carriers and parity combinations |
| Paired high-word carriers | 1,024 | Selected low pairs with all selected upper-word combinations |
| Complete preserved corpus | 8,097 | Every original label and occurrence |

The complete corpus has 7,853 distinct raw pairs and 244 repeated raw-pair rows.
It has 6,893 distinct normalized pairs and 1,204 repeated normalized-pair rows.
Repeated numerical stimuli under different labels remain separate actual calls.
Sharing low words is a scalar normalization property; this interface has no memory
alias geometry.

The preserved Python oracle computes the high word through 16-bit limb products
and explicit carries. Independent source tests additionally check the complete
catalog, the real unsigned C bridge, original file preservation, wrong-subject
facts and deterministic hash-seed behavior. Python model checks remain separate
from actual HIA and original-C target observations. The finite corpus is not an
exhaustive `u32 × u32` or `u64 × u64` execution.

## Pinned original C reference

The dedicated source lock binds the original `reciprocal_scale` definition in
`include/linux/math.h` at Linux commit
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`, together with the selected original
unsigned typedef dependencies and complete source files. It retains nine complete
original files and five exact regions totaling 214 bytes. The selected regions
include the unchanged function and original type definitions.

`tests/linux_reciprocal_scale_v2_reference.py` retains those exact regions in a
small explicit GNU C, little-endian LP64 bridge. Compile-time checks bind the byte
widths, original unsigned domains and the actual two-`u32`/`u32` prototype. Its only
export is `oracle_reciprocal_scale(val, ep_ro)`, which calls the original function.
The frozen helper binds the wrapper bytes; the source lock binds the original
regions and profile. No original numeric implementation is replaced by the Python
model.

The reference helper compiles twice with the recorded flags, controlled environment
and exact staged inputs. Both output files must be byte-identical, expose only the
declared wrapper, have no undefined imports or `DT_NEEDED`, and have the expected
actual dependency lists. Full compiler commands, metadata-query processes, tool
identities, source snapshots, original regions, linked libraries and ELF/text
observations are retained. Its independent preliminary pair is separate from the
fresh pair built inside the actual native campaign. Its saved verifier reads files
and performs no target call.

## Original HIA build and wrong subjects

The correct HIA source is loaded from the preserved version-1 path. Wrong variants
are additive build-output files; none overwrites that source. All nine modules
share the same single public export and original toolchain contract. Before any
compiler call the harness checks the unchanged public ABI limit and the actual
two-word signature.

Each module is compiled twice by the original subject compiler and admitted by an
original compiled prelink gate. A successful build records 27 compiler attempts,
27 completed compiler processes, nine actual gate calls and nine complete exported
stack proofs. The original decoder and unchanged 65,536-byte stack policy apply to
each complete linked module. Compiler-attempt audit records are separate from
completed-module counts so a failure before module completion remains visible.

| Wrong subject | Distinguishing HIA result for its supplied witness |
| --- | ---: |
| Left carrier not normalized | 4,294,967,295 |
| Right carrier not normalized | 4,294,967,295 |
| Shift by 31 | 8,589,934,588 |
| Shift by 33 | 2,147,483,647 |
| Return the low product word | 1 |
| Add instead of multiply | 1 |
| Wrap the product to 32 bits before shifting | 0 |
| Drop the result's high bit | 2,147,483,646 |

The witnesses are safe scalar calls, with no invalid pointer or undefined C
invocation. The first two use a high raw argument word; the other six use two
maximum normalized values. Each wrong HIA result must differ from the correct
independent expected result. C always uses the correct model, normalized arguments
and original library independently of the wrong HIA expectation.

## Isolated actual execution

The parent campaign builds its fresh original C pair and starts one separate
scalar worker. The worker loads nine HIA modules and one C reference through the
unchanged qualified sealed-memfd loader. Every library stays open throughout the
worker. Complete file/text identity and seals are checked before and after each
actual entry, and the loader receipt binds the exported addresses and linked code.

The worker runs all 8,097 preserved correct cases and eight wrong witnesses. For
each row it records an HIA attempt, HIA return, C attempt and C return, totaling
32,420 planned actual FFI events. Each full row retains its exact index, case label,
variant, two argument words, typed value and before/after code binding. The record
and event verifiers require exact Python integers and explicit width bounds;
`False == 0` in Python cannot make a Boolean a valid numeric observation.

The actual worker process ID is bound to its report, and its parent process ID to
the campaign launcher. Command arguments, exact output paths, stdout, stderr,
timeout, exit and process-group cleanup are retained. Successful qualification
requires normal exit, empty stderr and complete attempt/return counts. There is no
second redundant worker or fabricated protected-memory campaign. There are no
buffer contents, guard-page contacts, retained memory transitions or ownership
alias claims for this scalar-only ABI.

## Saved observations and audited replay

Saved verification checks every record against the exact planned sequence and the
preserved independent oracle. It validates full raw HIA words, the actual normalized
C words, real unsigned result types, the complete wrong-subject `u64` value and
the exact linked library used for that variant. The original labeled corpus and
both raw/normalized pair multiplicities are reconstructed from actual observations.

Forty saved-observation controls must be rejected. These alter copies of records
only: row indices and labels, a repeated stimulus's label, variant identity, missing
calls, argument words/order/arity, high-word normalization, numeric and Boolean
returns, signed/high-bit/narrowed results, complete code bindings and FFI events.
Event controls include missing returns, extra fields, changed entry/index and the
full-width wrong HIA result. These controls do not execute changed arguments and
are distinct from the eight actual compiled wrong subjects.

The campaign and worker must bind the same exact build and C-reference reports at
their fixed campaign-local paths. The verifier checks all source snapshots, runtime
and original-tool identities, complete linked graphs, output inventories, loader
receipts, child-process observations and case/event journals.

Audited replay wraps that full verification in the unchanged qualified replay
guard. It permits only the exact trusted static decoder over each bound immutable
HIA library. There are eighteen allowed decoder subprocesses: nine modules at the
campaign level and the same nine in the worker's complete build verification. A
successful receipt requires exactly eighteen attempts, zero rejections, completed
scope and an inactive final guard. No compiler, target library load, HIA entry,
original-C entry or guest is permitted during saved replay. Entry denial is the
first operation in the native invocation boundary, and the shared sealed loader
retains its original first-line denial.

## Commands, CI and retained scope

Use the existing qualified ordinary-tool restoration helper and fresh output paths:

```bash
python3 -I -S -B tools/run_ext2_dir_fd_stat_enumeration_v1_ci.py \
  --restore-tools --output /fresh/ordinary-tools
python3 -I -S -B tests/test_linux_reciprocal_scale_v2_native.py --build \
  --core-compiler /fresh/ordinary-tools/qualified-tools/core/native-compiler-rebuilt-2 \
  --disjoint-compiler-dir /fresh/ordinary-tools/qualified-tools/disjoint \
  --output /fresh/scale-build
python3 -I -S -B tests/test_linux_reciprocal_scale_v2_native.py \
  --run /fresh/scale-build/report.json --output /fresh/scale-native
python3 -I -S -B tests/test_linux_reciprocal_scale_v2_native.py \
  --replay /fresh/scale-native/report.json --output /fresh/scale-replay
```

The dedicated workflow checks preserved sources and independent model/reference
tests, restores the original tools, compiles all nine modules, runs the isolated
worker and performs audited saved replay. Its push and pull-request filters are
the identical exact source-dependency file set plus the original compiler-capsule
directory. The harness validates both lists against its complete source closure,
including non-Python gate/stack inputs and the actual restoration helper. Unrelated
Make, README and component changes do not trigger this campaign. All successful
or failed outputs are retained, and running jobs are not cancelled by a newer run.

Complete retention includes the original compiler restoration, source snapshots,
both fresh C compilations, every HIA object/linked graph, compiler-attempt journal,
all raw scalar observations/events, isolated-process output, replay audit,
preflights, meaningful failures and exact preparation records. An archive manifest
binds complete member bytes and modes and is checked against the live originals.
Independent full-record/archive readers and root publication review remain
separately identifiable.

Absolute original source, compiler and runtime paths remain part of the verifier's
contract. A retained capsule is not described as a tested fresh-location portable
restoration package without a separate successful restoration. The result remains
this finite native scalar comparison; it does not claim guest/default adoption,
all-input exhaustive execution, timing properties or the unrelated reciprocal
division functions.
