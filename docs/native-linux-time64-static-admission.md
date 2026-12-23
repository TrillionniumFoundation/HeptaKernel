# Static admission for the shared ordinary Linux time runner

R7 integrates static admission with the complete public runner
`2a4dea4188d82140bd01dcf40a24231bd5b97b55` at
`aa38ee7cc28f44b77dd71501735c70e131451fc2`. It preserves values,
arithmetic, old-timeval, calendar, predicates and jiffies, including the
published bool checks, named corpus adapter, complete Linux-lock reads and
scalar-only alignment rule. The R7 source-control cohort passed all 23 tests over 17 exact inputs;
complete input bytes and modes were unchanged. Its immutable preparation,
control streams and source archive are retained in
`validation/linux-time64-native-static-admission-20261223/source-r7/`.
The separate CI interface validation passed ten checks and two fragment-only
`make -n` observations. Neither source controls nor dry runs confer new native
execution credit.

## Static build boundary

The historical generic admission helper links and loads the subject library
before the all-export stack check. Its vectors list is empty, so this is an
extra library load without an extra subject-function call. This candidate
preserves the old evidence while changing new build admission:

1. Compile the unchanged subject twice and compare complete object bytes.
2. Admit those sealed bytes using the unchanged cap24 gate.
3. Link the sealed object with the recorded `ld`, explicit GNU hash and
   recorded `nm`; bind every symbol, ABI record and complete text byte.
4. Run the original all-export stack analysis.
5. Permit a later, explicitly requested host command to load the sealed
   subject library and check its complete mapped text before and after calls.

The original gate still loads and executes. The static helper permits its
exact gate path and the original process handle through an enumerated
`ctypes.dlopen` audit boundary. Other load events are recorded and refused.
A caught refusal or observer error remains fatal on context exit. This is
not a claim to intercept every I/O or native-execution mechanism.

The helper does not call the old generic subject observer. Its complete
`inspect_object`, `text_bindings` and `admit_and_link_static` functions
are explicit derivatives of
`tests/linux_time64_values_v1_build_support.py`, Git
`bd56ecc9972c443d7f9ef1bb3a0598a456580b24`.
Their six/five/five fixed substitutions reverse to the entire original
functions. No shared helper, compiler, ABI, gate or stack threshold changes.

The GNU command remains:
```text
ld -shared --no-undefined -Bsymbolic --hash-style=gnu -z noexecstack -o LIBRARY SEALED_OBJECT
```

The verifier matches all ten arguments and the exact sealed descriptor
position. It also requires the entire linked `.text` size and bytes to
equal the original closed object's entire `.text`; an interior slice alone
is insufficient. The ordinary-ELF validator remains exact published
`a9bd03c973791df6c65a256b088cc78da2126b30`, including the valid empty GNU
bucket fix and all loader-visible metadata checks.

## Restricted jiffies bool contract

The previous helper accepted result code 1. R7 retains that branch's exact
assertions and adds a branch solely for the existing five-export jiffies
contract. Seeing any result code 5 requires both complete pinned files:

| Input | Bytes | SHA256 | Git blob |
| --- | ---: | --- | --- |
| `src/linux_jiffies64_v1.hepta` | 1,644 | `3977553fb28e95becfd175c667dff1737b6d04dcb4116142265f2b2f81e11617` | `45f81a6886c901ea9670fdbd97473873f5a56794` |
| `compatibility/native-linux-jiffies64-v1-abi.json` | 8,537 | `9ac3d9eb75358a5a9ef97c400f912e1d57f0953d23a1ee7611fdb927f08efe0c` | `e74305e0da57fde8f6985e6f80996251d2d85c68` |

The supplied contract must equal the same-buffer parsed pinned ABI under
canonical JSON, keeping boolean values distinct from integers. Its ordered
metadata records must exactly match:

| Export suffix after `native_linux_` | Parameter codes | Result | Effects | Words | Calls | Contract |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| `time_after64_v1` | [1, 1] | 5 | 0 | 2 | 0 | 1 |
| `time_before64_v1` | [1, 1] | 5 | 0 | 2 | 0 | 1 |
| `time_after_eq64_v1` | [1, 1] | 5 | 0 | 2 | 0 | 1 |
| `time_before_eq64_v1` | [1, 1] | 5 | 0 | 2 | 0 | 1 |
| `time_in_range64_v1` | [1, 1, 1] | 5 | 0 | 3 | 0 | 1 |

All five are ordinary export-kind 2 records, in order, with no imports.
Different names, mixed u64/bool exports, borrowed parameters, effects,
contracts, missing/reordered exports or changed file bytes are refused.
Canonical results remain integer 0 or 1. This does not admit an arbitrary
bool-returning program.

The public recorder still uses its u64 return carrier and validates the full
word against the canonical integer result. High return bits cannot be hidden
by truth coercion. No additional corpus execution is implied.

## Complete inverses and preserved functions

Exactly ten native substitutions reverse R7 to every byte of the
36,751-byte aa38 public runner. Independently reversing the five public
aa38 patch blocks recovers the exact frozen 37,001-byte R6 runner,
`de7e4a9a3baf47d74e2c1160ca87007408cbf0b6`.
Reversing the earlier eight 23f changes then recovers frozen R5,
`6e1fc55ac9ab0edba31c540d7d4f3495c49427ae`.
Four explicit helper substitutions reverse the entire R7 helper to the
28,032-byte R6/R5 helper `08f9f12d5e2045666e628e1a28e7fb604d261bfc`.

Seventeen complete public blocks remain unchanged, including host, replay,
case validation, compiler verification, mapped-text loading, observations,
alignment selection and the complete new component/Linux-lock readers.
The three static graph functions and the entire original static receipt
verifier are unchanged. The helper's u64 result branch remains unchanged.

New build reports retain schema
`heptakernel.linux-time64-native-build.v2`; host reports use
`heptakernel.linux-time64-native-host.v2`. Static receipts describe linked
text and zero subject loads without fabricating a mapped-subject observation.
The exact historical v1 admission branch is still readable by existing
retained-data controls. The active build verifier admits only v2.

## Qualified source checks

The source entry declares exactly seventeen inputs: the candidate native
runner, static helper and controls; the original bd56 helper as source data;
six component ABIs; the jiffies HIA; the immutable strict-replay capsule
containing the original 113f native source; unchanged ordinary-ELF code;
both original observer/replay control files; and the two original failed-link
ELF fixtures. Their full bytes and modes are checked before and after.

The 23 passing tests retain fifteen complete R6 test methods, rename one
retained-block method and extend three methods for six components and the
additional public inverse. Four new methods check:

- Complete R6 native/helper inverse, including unchanged graph/receipt functions.
- The exact jiffies records and eighteen invalid contract variants.
- Full-source/full-ABI pin refusal with five HIA and three ABI byte mutations.
- The preserved public result registry, corpus mapping and Linux-lock consumers.

The prior GNU argv checks, full linked-text requirement, original failed ELF
section rejection, complete function inverses, alignment counterexamples and
synthetic load-boundary controls remain. The original 17 observer and
25 replay methods are checked as exact source files here; they are not
reexecuted by this entry. The native runner and component models are never
imported by the source controls. Importing the static helper uses only the
standard library; the ordinary-ELF parser is used only on data.

An execution audit rejects actual subprocess, ctypes load/call, fork, spawn
and exec events. Direct synthetic observer events are explicitly synthetic.
The input inventory includes before/after snapshot reads; it does not claim
to intercept arbitrary process I/O.

The source-only entry used by the completed cohort is:
```sh
python3 -I -S -B tests/test_linux_time64_native_static.py \
  --output /absolute/private/time64-static-source-controls
```

Its output must be fresh and outside the checkout. No source-control result
qualifies a later compiler, gate, decoder or subject campaign.

## Composition and separate qualification

| Component | Records / exports | Metadata bytes | Published named cases | Planned alignments |
| --- | ---: | ---: | ---: | --- |
| values | 5 | 1,632 | 2,218 | 0, 1 |
| arithmetic | 3 | 992 | 2,415 | 0, 1 |
| timeval | 1 | 352 | 2,058 | 0, 1 |
| calendar | 1 | 352 | 429 | 0 |
| predicates | 2 | 672 | 2,196 | 0, 1 |
| jiffies | 5 | 1,632 | 7,488 | 0 |

Every component remains one closed ordinary object with zero imports and
relocations and at most six flattened parameter words. Jiffies preserves all
7,488 named records, including repeated argument vectors; it does not silently
replace that corpus with its 7,456 distinct entry/argument tuples.
Calendar has no root buffers; its signed time words are data, not errno.
Predicates have only read-only views. Jiffies has no root buffers and returns
canonical bool words.

A future static build still requires two subject compilations, one original
Core gate compilation, one ordinary gate call and one decoder, with zero
subject-library loads/calls during building. Every later campaign must derive
actual counts from its complete journals, not this plan.

R5's three static builds and 13,382 ordinary calls are frozen historical
results. R6's 19 source controls passed over fifteen explicit inputs; its
five-component staging and runtime campaigns never started. R7 inherits no
execution credit from either.

The combined R7 source tree subsequently passed 131 controls in eight
separate durable processes: observer 17, retained-data replay 25,
ordinary-ELF parser 13, calendar 8, jiffies observer 10, jiffies adapter 6,
read-only alias 35, and protected-runner controls 17. All 139 physical source
files and nine qualified-tool files were reread byte-for-byte with unchanged
modes after the tests. The measured native source declarations contain 82
files for each of values, arithmetic, timeval, calendar and predicates, and
86 for jiffies; their union contains 116. The alias and protected declarations
contain 94 and 84 respectively. These measured inventories and successful
source controls establish the combined input tree, not a native campaign.

The companion protected-runner change now includes the exact recorded linker
and nm identities required by `verify_static_link`. The alias change retains
original redirected streams, timeout partial output and phase-failure
journals. Its public verify command delegates through the corrected
`run_saved_verification` name. Both changes passed their standalone controls
and the combined cohort above.

The complete source-regression evidence is retained under
`validation/linux-time64-native-static-admission-20261223/combined-regression-r7/`;
the CI interface evidence is under
`validation/linux-time64-native-static-ci-r7-20261223/`.
The seventeen-input static source test remains a distinct smaller input set.
Each subsequent build, host, saved replay, alias-native or protected-page
campaign requires its own actual command and result. Hardware clocks, clock
syscalls, timers, privileged subjects and guest boots remain outside this
supplied-value work.

## Historical failures retained

R3's values and arithmetic static links failed at the unchanged ordinary-ELF
validator because the linker emitted an extra allocated SysV `.hash`.
Jobs `1a2a1d825b8-d253-1122f` and `1a2a1d8415b-d253-11235` remain intact.
Their complete ELF fixtures are still read by the source tests and must fail
at that original section allowlist. R4 was superseded without executing its
source request when timeval was published. R5 later passed with the explicit
GNU hash contract. No original report or failure is rewritten.
