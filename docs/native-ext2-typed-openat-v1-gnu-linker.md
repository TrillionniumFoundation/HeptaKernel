# Deterministic ordinary ELF linking for typed openat v1

The eight-object typed-openat graph now selects `--hash-style=gnu` explicitly and
checks its loader-visible metadata before reporting `COMPILED`. Saved graph
verification repeats the same check. The ordinary ELF validator and all HIA
subject sources remain unchanged.

## Failure and correction

[GitHub Actions run 51585320723](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/51585320723)
compiled and linked the graph, then failed before its native openat cases. Its
recorded linker command omitted a hash-style option. The produced library
contained both a 72-byte allocated `.hash` section and a `.gnu.hash` section;
the existing ordinary loader contract accepts GNU hash metadata only.

The original failed library has SHA-256
`48805c21dc3f8531beff0b1ac414fc783662756fcbf1b99fab891128e782207c`.
Relinking its eight original HIA objects with explicit GNU hash selection passes
the unchanged validator. All 12 exports and the entire 470,642-byte linked
`.text` remain identical to the failed CI output.

The builder preserves the pinned parent linking function with one explicit
derivation: insertion of `--hash-style=gnu` in the subject linker command. It
checks the complete function bytes against that derivation and records both
function digests. The other six preserved verifier functions retain their exact
parent bytes.

The regression executes the production linking path through a real linker
wrapper that supplies `--hash-style=both` as its host default. The explicit GNU
option wins, and loader admission succeeds. A separate real link using both hash
tables is still rejected. The checks also bind complete relocated code to the
original HIA objects and reject changes to the narrowly defined derivation.

## Executed validation

| Check | Result |
| --- | --- |
| Canonical compiler restoration | 455 archive members verified; Core, Views and Disjoint qualifications accepted |
| Fresh eight-object graph | 17 actual HIA compiler invocations and 1 native prelink gate invocation; `COMPILED` |
| Real linker regression | 3 tests passed; an additional Core compile and native prelink gate invocation; no subject entry calls |
| Existing host controls | 24 tests passed |
| Existing ordinary ELF controls | 13 tests passed |
| Existing host admission controls | 12 tests passed |
| Ordinary native openat matrix | 225 calls returned and matched independent expectations |
| Continuous descriptor lifecycles | 105 calls across three block-size flows; all passed |
| Lifecycle controls | 28 tests passed, including the actual saved native receipt |
| Independent saved host and lifecycle checks | Both passed; zero new subject calls and zero library loads |

There are **80 control tests** and **330 native subject calls** in this campaign.
The two native campaigns each load one admitted library. The standalone graph
and regression gate invocations are recorded separately from subject calls.
This is ordinary host execution; it grants no privileged execution, guest boot,
default runtime adoption, or full Linux acceptance credit.

## Reproduce

Run from the repository root on a supported Linux x86-64 host with Python,
GNU binutils and the retained validation capsules available. Each target requires
fresh output directories. The existing Make wrapper creates the owned mode-0700
temporary directory and preserves command exits and both output streams.

```sh
set -eu
export TYPED_OPENAT_V1_WORK="$(mktemp -d /tmp/heptakernel-openat-gnu.XXXXXX)"
export TYPED_OPENAT_V1_CORE_COMPILER="$TYPED_OPENAT_V1_WORK/restored-tools/qualified-tools/core/native-compiler-rebuilt-2"
export TYPED_OPENAT_V1_VIEWS_COMPILER_DIR="$TYPED_OPENAT_V1_WORK/restored-tools/qualified-tools/views"
export TYPED_OPENAT_V1_DISJOINT_COMPILER_DIR="$TYPED_OPENAT_V1_WORK/restored-tools/qualified-tools/disjoint"
for target in \
  restore-ext2-typed-openat-v1-tools \
  build-ext2-typed-openat-v1-graph \
  check-ext2-typed-openat-v1-host-controls \
  run-ext2-typed-openat-v1-host \
  verify-ext2-typed-openat-v1-host \
  run-ext2-typed-openat-v1-lifecycle \
  verify-ext2-typed-openat-v1-lifecycle \
  check-ext2-typed-openat-v1-lifecycle-controls
do
  make -f tools/ext2_typed_openat_v1.mk "$target"
done
```

## Retained records and environment recovery

The [validation report](../validation/ext2-typed-openat-v1-gnu-linker-20261225/report.json)
contains the exact commands, original statuses, report identities, counts and
scope. Its [raw evidence archive](../validation/ext2-typed-openat-v1-gnu-linker-20261225/raw-evidence.tar.xz)
retains the qualified tools, original CI failure samples, fresh graph, native
observations, saved checks, control logs and tested source files. Every archived
file was reread and checked for complete bytes, size and mode. Absolute paths in
original receipts are preserved; the archive manifest records their restoration
locations.

The first direct native invocations rejected the inherited temporary directory
because it did not satisfy the existing private-directory requirement. They made
zero subject calls. Fresh runs used an owned mode-0700 directory, matching the
Make wrapper. Initial saved-verification attempts then encountered `ENOSPC` on
the shared workspace filesystem. Their original failures and partial files are
retained. Successful saved checks used fresh directories on `/tmp`; no original
failed outcome was changed to a pass.
