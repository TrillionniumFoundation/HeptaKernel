# Native execution of Linux bitmap_weight_andnot v1

This adds a private native execution and saved-data replay lane for the existing
`src/linux_bitmap_weight_andnot_v1.hepta`. Both public exports completed actual
x86-64 host execution. The original HIA file, all 68 frozen SOURCE20 inputs,
original SOURCE20 receipts, shared native runner, and kernel default remain
unchanged.

## Observed result

The single execution job `1a2bc7871ff-49c7-7c63` finished with authoritative
`succeeded / exit 0 / output_complete`. Its four stages retained their complete
commands, stdout, stderr and process-group cleanup outcomes.

| Measurement | Actual result |
| --- | ---: |
| Original cases retained | 2,042 |
| Cases per value profile | 1,021 |
| Pointer alignments per case | 8: offsets 0 through 7 |
| Calls to `native_linux_bitmap_weight_andnot32_v1` | 8,168 |
| Calls to `native_linux_bitmap_weight_andnot64_v1` | 8,168 |
| Total subject calls | 16,336 |
| Complete input-root and guard bytes compared | 7,847,032 |
| Subject compiles | 2, with identical complete object bytes |
| Native admission gate calls | 1 |
| Subject library loads | 1 |
| Saved-data calls independently rechecked | 16,336 |
| New compilers, subject loads, subject calls or decoders during saved replay | 0 |
| Guest executions | 0 |

The two names denote 32-bit and 64-bit bitmap value profiles in the same
ELF64 / System V host ABI. They do not establish execution of a 32-bit machine
ABI. The standalone stack proof reports a maximum of 19,504 bytes against
a 65,536-byte allocation; it is not a production-kernel stack proof.

The complete compiled object is 18,480 bytes with SHA256
`bf33a21a6bab4a827875adb999d398a7a59a41b64911e4e1348b282adfb6f7b0`.
Its 16,984-byte text has SHA256
`ba8db4326c600baff9ae200db84f03c518f7eed61f306faffb813c935e357e28`.
The recorded actual loaded text, entry addresses, immutable link inputs,
metadata, saved decoder output and complete object are bound together.

## Scope and prior evidence

The target is **bitmap_weight_andnot**, a population-count reduction.
The earlier binary-v1 lane already executed the distinct
`bitmap_andnot32/64` operations 4,640 times each. Those 9,280 calls were
not repeated and do not supply this new qualification.

Before this work, the weight_andnot evidence tree contained SOURCE20 only.
The retained original root-result Git blob is
`cd9eb8a6fda895895fd4fb92d1d3a9129eb381f1`; this identifier is a blob, not
a commit. Its 20 source tests and 68 source files remain original bytes.
Its recorded missing raw-body archive remains pending: this new native
campaign neither reconstructs those missing historical bodies nor treats
SOURCE20 as native execution.

The source preparation compared all 68 original files by complete bytes,
SHA256 and Git blob. Their shared-workspace copies had mode 0600 although
the original source manifest declares 0644. Only newly created isolated
copies received the declared 0644 mode. The originals were not changed.
That distinction is recorded in the source preparation evidence.

This lane does not add a production caller, boot path, ABI promotion or
guest qualification. `default_runtime_integrated` is false and
`full_linux_acceptance` remains `HOLD`.

## Private source boundary

Four new Python files own this lane:

- `tests/linux_bitmap_weight_andnot_native_cases.py`: preserves the entire
  original corpus and provides the readonly paired-input adapter.
- `tests/linux_bitmap_weight_andnot_native_sources.py`: validates the
  original 68-file source manifest and complete derivation recipes.
- `tests/linux_bitmap_weight_andnot_native_v1.py`: private compiler,
  admission, HOST and execution-denying SAVED entry points.
- `tests/test_linux_bitmap_weight_andnot_native_v1.py`: source/data,
  execution-boundary and captured-record refusal controls.

The adapter is derived from a pinned complete readonly paired-input adapter
through nine explicit edit groups. The native entry point is derived from
a pinned complete private bitremap runner through eight explicit edit groups.
Both complete inverse transformations must reproduce their pinned parent
bytes exactly. Parent texts, identities, the original SOURCE20 manifest and
receipts, and the complete recipe are retained under
`tests/fixtures/linux_bitmap_weight_andnot_native_v1/`.

The source path exception is confined to this private component's absent
standalone author script. The substitute boundary verifies the complete
original 68-file author/source/reference/data closure plus the new private
files and recipe. It does not fabricate a missing author or reduce the
retained source closure. The actual build records 154 source inputs, while
the isolated preparation retains all 231 files and verifies them unchanged
before and after every execution stage.

## Semantics and observations

Each case owns one readonly captured root. Two logical bitmap slices may
overlap or alias completely within it. The adapter preserves both original
raw u64 arguments exactly. Only the logical bit-count interpretation uses
its low 32 bits; the right-slice offset retains all 64 bits.

The profile admits roots up to 8,192 bytes and nonzero logical counts up to
32,768 bits. Both inputs must contain the complete final storage word.
The root-capacity check precedes the zero-count shortcut; a valid zero count
returns zero without consuming the right offset. Refusal values are checked
as complete u64 values. The independent retained integer oracle computes
the population of the left bits that are absent from the right, masking
the unused final bits.

HOST compares the complete root and its 32-byte prefix and suffix guards,
including the chosen pointer alignment, after each actual call. It retains
all original arguments, actual addresses, exact result types and full
before/after bytes. These observations prove the sampled readonly contract
and its source/ABI binding; they do not claim hardware tracing of every
intermediate write.

The original disjoint compiler validator and Core compiler identity pin
remain active. Static admission cannot load the subject library, and HOST
loads the subject only after admission. SAVED installs the inherited
execution-denying audit boundary and reconstructs every case and journal
entry from the retained data.

## Refusal controls

The pure-data preflight includes 14 hand-checked literal cases, 16 argument
refusals, four full-source or component-scope refusals, and two attempted
execution refusals. These checks run again as part of the final controls
stage; repeated execution of the same checks is not counted as new distinct
controls.

Fourteen independent captured-data controls change the result value,
result type, count high word, right-offset high word, readonly payload,
prefix guard, suffix guard, pointer offset, original argument bytes,
unexpected observation field, missing call, duplicate call, journal order,
or loaded-text identity. Before each refusal the mutated report's artifact
hash declarations are recomputed consistently. The complete saved-data
reader must still reject the record semantically.

Every mutated observation stream, journal and report is retained. Mutations
touch fresh capture copies or in-memory source strings only. The original
HOST, build, source files and saved result are preserved and checked.
No live source is removed, moved or temporarily edited by these controls.

## Reproduction

Use a fresh output path for each command. The compiler arguments must refer
to qualified payloads accepted by the unchanged validators. Set a task-owned
`TMPDIR` because the execution host's global temporary directory may be full.

```sh
python3 -I -S -B tests/linux_bitmap_weight_andnot_native_v1.py build \
  --component bitmap_weight_andnot \
  --core-compiler /absolute/qualified/core/native-compiler-rebuilt-2 \
  --disjoint-compiler-dir /absolute/qualified/disjoint \
  --output /absolute/fresh/build

python3 -I -S -B tests/linux_bitmap_weight_andnot_native_v1.py run \
  --build-report /absolute/fresh/build/report.json \
  --output /absolute/fresh/host

python3 -I -S -B tests/linux_bitmap_weight_andnot_native_v1.py verify \
  --report /absolute/fresh/host/report.json \
  --output /absolute/fresh/saved

python3 -I -S -B tests/test_linux_bitmap_weight_andnot_native_v1.py \
  --host-report /absolute/fresh/host/report.json \
  --output /absolute/fresh/controls
```

Running the last command without `--host-report` performs only the source,
data and execution-boundary checks. Saved replay does not compile, decode,
load or call the subject.

## Published evidence

The complete evidence is under
`validation/native-linux-bitmap-weight-andnot-execution-v1-20261228/`.
The index names the ordered archive parts, their complete SHA256 and Git
blob identities, and the compressed full member manifest. Each member
records its original absolute path, size, mode and complete SHA256.
Original report path fields are preserved, not rebased to the archive.

The archive includes the full isolated source preparation, all build
artifacts and source snapshots, actual HOST observations and journal,
SAVED result, all controls and mutated captures, controllers, authoritative
job receipts, source preflight, both used compiler qualification payloads
and the exact decoder executable as static evidence. It is an evidence
bundle; the host Python interpreter, system linker and their operating
system are not a portable execution environment.

The execution report SHA256 is
`824d4b5957727345ed33539941a8fda290cbe08499d32fe7bd9a43534a5a1869`.
The HOST report SHA256 is
`c854e3e7b4c32ee8ac20af100cefc32d1d60d00202d0a64cf4df8d1dfe774eeb`.
The SAVED report SHA256 is
`8f40954391de0561bfe70598330908c37a2d225af9cddba69bcbd0133079b796`.
The controls report SHA256 is
`31efaea5d5dae232b37b1ef0bf9cf6d7071679affcfe9f8466574c6f8f955678`.
