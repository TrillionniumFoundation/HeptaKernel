# Ordinary typed openat native host campaign

`tests/test_ext2_typed_openat_v1_host.py` consumes a newly built, verified
eight-object report from `ext2_typed_openat_v1_enumeration_build_support.py`.
It does not compile, relink or replace the HIA subject, author, builder, owner,
or independent reference models. The only called subject export is
`native_ext2_typed_openat_v1`.

## Exact scope and ABI

The entry receives six native x86-64 SysV register words, ordered as
`image_pointer, image_length, context_pointer, context_length,
captured_path_pointer, captured_path_length`. Its ordinary ABI is `[6,7,6]`,
result `u64`, effects 14, contract 1. The exact admitted context is 1,336,192
bytes and the exact captured pathname is 4,096 bytes. Shape-refusal cases pass
their actual allocated lengths, including zero, not fabricated extents.

Every call uses three separate owned allocations. Both 32-byte guards on each
allocation participate in the disjointness check. The original pathname pointer
inside the request is opaque: only the separately allocated captured path is
passed as a native buffer. Unknown pointers, overlap, altered allocation
addresses, oversized allocations and inconsistent extents are rejected before
the subject call.

All **225 existing independent cases** run: 103 successes and 122 refusals,
including seven directory-adapter refusals whose only permitted mutation is
the eight-byte query at context `[23328:23336]`. Each case compares its authored
tree/literal expectation with the separate raw-image model before execution.
The actual native result is then compared against every byte of all three roots
and all six guards. The original 128 request bytes remain unchanged.

Cases include 1/2/4 KiB geometries; relative directory descriptors and model
alias/reuse states; raw non-UTF-8 names; full-width syscall selection and low32
arguments; capacity/generation precedence; first-NUL and pathname bounds;
directory-record corruption; and direct/single/double mapping through a 1 MiB
directory. Setup states are **model-established**, not native lifecycle calls.
There is no native init, dup, close, syscall, usercopy or guest credit.

## Commands

Run from the unchanged checkout using a canonical absolute workspace outside it.
The host requires Linux x86-64, 64-bit pointer/size types, memfd sealing,
`/proc/self/maps`, and the original qualified compiler files retained by the
graph report. Only `objdump` runs during graph verification; compilers and the
ordinary native admission gate are not rerun.
Sealing uses the repository's existing `hia_object_snapshot` Linux UAPI
compatibility values when the Python build does not expose the `fcntl` names;
an actual memfd readback/write/truncate control checks this path.

```sh
work=/workspace/scratch/1bc290c9ba72/heptakernel-work
mkdir -p "$work/openat-host-tmp"
chmod 700 "$work/openat-host-tmp"
export TMPDIR="$work/openat-host-tmp"

python3 -I -S -B tests/test_ext2_typed_openat_v1_host_controls.py \
  --graph-report "$work/openat-graph/report.json"

python3 -I -S -B tests/test_ext2_typed_openat_v1_host.py \
  --graph-report "$work/openat-graph/report.json" \
  --output "$work/openat-host"

python3 -I -S -B tests/test_ext2_typed_openat_v1_host.py \
  --verify-only "$work/openat-host/report.json" \
  --output "$work/openat-host-replay"
```

Each output directory must be fresh and disjoint from the checkout, graph and
original campaign roots. Existing evidence is never overwritten. Source-only
preflight uses `--source-only --output "$work/openat-host-source"`. Unit controls
can run without `--graph-report`; that skips only the actual graph-mutation
control. The controls themselves make no subject calls or library loads.

The existing `tools/ext2_typed_openat_v1.mk` also provides logged source-preflight,
host-control, native-run and saved-replay targets. A complete fresh campaign uses
the following sequence, preserving both command streams and original exit codes:

```sh
work="$(pwd -P)-typed-openat-native"
export TYPED_OPENAT_V1_WORK="$work"
export TYPED_OPENAT_V1_CORE_COMPILER="$work/restored-tools/qualified-tools/core/native-compiler-rebuilt-2"
export TYPED_OPENAT_V1_VIEWS_COMPILER_DIR="$work/restored-tools/qualified-tools/views"
export TYPED_OPENAT_V1_DISJOINT_COMPILER_DIR="$work/restored-tools/qualified-tools/disjoint"
for target in check-ext2-typed-openat-v1-source check-ext2-typed-openat-v1-models \
              restore-ext2-typed-openat-v1-tools build-ext2-typed-openat-v1-graph \
              check-ext2-typed-openat-v1-host-source check-ext2-typed-openat-v1-host-controls \
              run-ext2-typed-openat-v1-host verify-ext2-typed-openat-v1-host; do
  make -f tools/ext2_typed_openat_v1.mk "$target" || exit "$?"
done
```

The native host workflow runs this sequence on pushes and pull requests. It uses
read-only repository permission, fixed action revisions and a private mode-0700
temporary directory. The workflow has no recurring schedule. A host-control
target requires the actual graph report, so its graph mutation test is not skipped.

## Admission and native evidence

Before loading, the original graph verifier rechecks qualified tools, source
snapshots, all eight objects, ABI records, whole linked text, relocation targets
and all export stack bounds. The host additionally rejects constructors,
external dynamic dependencies, dynamic relocations and writable executable
load segments. The ordinary ELF reader binds `PT_DYNAMIC` to the checked section,
requires ordinary FUNC entries in the loader-visible dynamic symbol table, and
checks all symbol/string/hash-table and segment bounds. The complete original
gate qualification, input bundle, output ordering, workspace, seals and immutable
input receipt must agree with the retained static-link report.
It copies the admitted complete library into a sealed memfd,
checks complete readback and an actual rejected write, and loads that file once.
All twelve exported addresses must agree on the same load base. The complete
text must lie inside the memfd's recorded resident read/execute mapping before
the harness reads it; loaded text is compared before and after calls.

`calls.jsonl` journals each call boundary and each returned value.
`call-progress.json` separately counts attempted and returned calls;
`pending-call.json` preserves the last pre-call roots and allocation facts.
`observations.jsonl` retains each actual return, complete before/after root
references, addresses, sizes and guards. The referenced content-addressed
`buffers/*.xz` contain losslessly compressed raw bytes, not just digests.
Observed bytes are saved before acceptance comparisons, so a wrong return or
mutation is retained in a failed campaign. The `report.json` and input snapshots
bind sources, the graph report, model inventory and all generated artifacts.

A successful native run has exactly **225 attempted and 225 returned subject
calls**, one load attempt, one successful `ctypes.CDLL` return and one admitted
library. It performs zero new HIA compilations, zero gate calls, zero privileged
calls and zero guests. Graph verification before and after uses two decoder
processes. Python/ctypes allocation and memory-copy helpers are not HIA subject
calls. An interrupted process cannot establish a successful return for its
last attempted call; the durable call-boundary state must not be relabelled PASS.

## Saved replay and limits

`--verify-only` requires an original native PASS, not a source-only run or a
previous replay. It checks the original graph and complete source/artifact
bindings, recomputes all independent expectations, decompresses bounded raw
observations, compares all roots and guards, and reconciles every journal
entry, allocation extent and exact call count. Evidence lines are bounded;
decompression has output and memory limits and rejects trailing streams.

Replay has **zero new native subject calls and zero library loads**. Its audit
barrier rejects loading, native memory reads and process execution other than
the two original graph-verifier decoder invocations. Recorded pointer values
are checked as integers only and are never dereferenced during replay. The
original evidence remains unchanged, and the replay writes a separate report.
Source and graph paths must remain available and unchanged: this is a bound
local replay, not a portable archive or independent attestation of execution.

The replay checks the saved RX mapping, memfd inode, complete text extent,
load base and every exported address. Attempted/returned counts and their bounds
must agree. Artifact inventory hashing streams bounded files and rejects an
oversized compressed input before reading it. Twelve pure-data receipt controls
exercise missing/inconsistent gate, mapping and counter fields plus read limits;
they perform zero native calls, library loads or decoder processes. The Make
host-control target runs these controls, the original 24 host controls and the
12 shared ordinary ELF controls, with the actual graph supplied.

This campaign qualifies only the bounded captured-path ordinary entry on these
fixtures. Guard bytes are not protected pages, and logically immutable inputs
are checked after execution rather than hardware write-protected. Physical
fault rollback, complete Linux pathname semantics, non-root parent traversal,
permissions, mounts, symlink following, syscall/default-runtime integration,
kernel-stack callers, usercopy and guest execution remain separate work.
Full Linux acceptance remains **HOLD**.
