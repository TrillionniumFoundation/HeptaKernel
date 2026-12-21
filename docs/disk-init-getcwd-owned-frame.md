# Fixed-root getcwd owned-frame candidate

`native_disk_init_getcwd_owned_frame` is an additive ordinary-HIA coordinator,
not a replacement for the default disk-init runtime. It preserves the complete
existing owned-usercopy frontend behind a private entry and delegates every
non-79 syscall to that predecessor. The independent export allows compilation,
provider admission and guest qualification before changing the default graph.

## Request and result path

The wrapper checks all root shapes before reading data, then checks process
state and uses the original frame adapter. Only the syscall-number low word is
masked; the destination and size remain full-width values. Size zero or one
returns ERANGE before any destination classification or planner call.

For a destination in the existing legacy window, the wrapper calls the exact
standalone getcwd owner. That owner validates the complete two-byte interval
before writing `/\0`. For an owned destination, the wrapper stages those two
bytes privately, restores the saved destination after ending both loans, and
requests a checked **two-byte** copy plan. The capacity supplied by the caller
is never used as a copy length. The usercopy planner and transfer endpoints are
unchanged external providers, not Python replacements or new raw intrinsics.

The wrapper requires exactly two planned bytes before calling the original
checked transfer endpoint, and exactly two copied bytes before publishing raw
length 2. A short plan returns EFAULT without invoking transfer; an oversized
plan or inconsistent transfer result returns EIO. Known planner errno values
remain full-width. This does not promise rollback after a provider has made a
partial write, nor does it add general page-fault recovery.

All non-result frame bytes, unrelated user bytes and retained context regions
follow the existing contracts. The owner/mapping lifetime, aliasing, alignment,
identity mapping, CR3 and IF/DF preconditions of the original providers remain
mandatory. The current directory is still the immutable resident root `/`.

## Source binding and qualification

The author pins the entire predecessor frontend, standalone getcwd owner,
usercopy planner and transfer sources. Exact inversion recovers the complete
predecessor. The source and ABI are generated only through `apply_patch` and
`--check` does not write either file. Optimization cannot bypass the explicit
author checks.

The dedicated offline workflow runs:

```bash
python3 -I -S -B tools/author_disk_init_getcwd_owned_frame.py --check
python3 -I -S -B tests/test_disk_init_getcwd_owned_frame_contract.py
python3 -I -S -B tests/test_disk_init_getcwd_owned_frame_build_support.py
python3 -I -S -B tests/test_newfstatat_frame_oracle_binding.py
python3 -I -S -B tests/test_disk_init_getcwd_owned_provider_binding.py
python3 -I -S -B tests/test_disk_init_getcwd_owned_selection.py
python3 -I -S -B tests/disk_init_getcwd_owned_selection_support.py --help
```

The 23-test suite compares complete roots and exercises precedence, high-width
inputs, two-byte staging, predecessor delegation, loan lifetime and mutations.
Its interpreter stops at real external-provider boundaries; it does not inject
provider results and describe them as an end-to-end owned copy. Source-block
tests for post-provider result handling are separate finite checks.

The additional 34-test build/readback suite covers complete source binding,
the unchanged provider signatures, isolated CLI operation, optimization refusal,
create-only output directories, failed and timed-out compilation, inconsistent
outputs, source/compiler changes and mutated readback inputs. Its compiler
processes and object-inspection results are deliberately mocked: those fixture
bytes provide **zero native compilation or execution credit**.

## Reproducible native compilation without candidate execution

`tests/disk_init_getcwd_owned_frame_build_support.py` requires the exact
qualified **User-view** compiler directory accepted by
`tools/bootstrap_hia_user_views.py`. An ordinary disjoint-view compiler is not
interchangeable. Compiler hashes alone are insufficient: the complete original
bootstrap report, captured inputs, stage outputs, repeated compiler artifacts
and contract-4 probe must still pass their existing locked checks. The builder
does not rebuild a compiler, relax a lock or generate machine code in Python.

```bash
python3 -I -S -B tests/disk_init_getcwd_owned_frame_build_support.py \
  --user-views-compiler-dir "$QUALIFIED_USER_VIEWS" \
  --output "$FRESH_OWNED_GETCWD_BUILD"
python3 -I -S -B tests/disk_init_getcwd_owned_frame_build_support.py \
  --verify-report "$FRESH_OWNED_GETCWD_BUILD/report.json"
```

The build output directory must not already exist. The entrypoint binds the
complete source closure and retains its input snapshots before invoking the
qualified native compiler twice, each with the exact source on stdin, an empty
PATH and a 90-second timeout. It retains every compiler stdout/stderr and
failure receipt rather than silently retrying a failed attempt. Both outputs
must be byte-identical. The existing strict User-view object observer checks
the independently authored 19 imports, one export, **20 metadata records** and
**37 external relocations**. Only the existing planner and transfer import
call counts increase, from five to six each; their signatures and effect masks
do not change.

Saved-report verification rereads the current source closure, its snapshots,
compiler qualification, original compiler streams, emitted object and observed
object contract. It does not compile, link, load or execute the candidate.
Successful status is deliberately `COMPILED`, not runtime `PASS`. Both modes
require zero candidate native calls, actual privileged calls and guest
executions; native-prelink, mixed-profile-gate, runtime and default-integration
claims remain false. A structural compiler record is not provider-composition
or whole-language refinement evidence.

Source/oracle results do not establish native compilation, native prelink
admission, actual owned copies or guest execution. The default runtime graph
is unchanged. Actual exact-source compilation is now retained in the separate checkpoint
below. The next acceptance steps are checked current-provider composition,
negative ownership/mapping cases and a real guest
syscall/result-publication campaign. Mutable cwd, mounts, chdir, unreachable
directories and complete Linux behavior remain open.

See the [candidate checkpoint](../validation/disk-init-getcwd-owned-frame-20261221/README.md).
The [build/readback regression checkpoint](../validation/disk-init-getcwd-owned-build-20261221/README.md)
records the additional offline admission checks separately from native results.
`runtime_qualified=false`, `default_runtime_integrated=false` and
`full_linux_acceptance=HOLD` remain explicit.

## Observed native compiler outputs and provider reader

The [actual native build](../validation/disk-init-getcwd-owned-native-20261221/README.md)
uses the qualified compiler twice, not the mocked subprocesses in the unit
suite. Both outputs are the same 131,928-byte object with SHA-256
`96e070400e34aee220d316183e8b1b95302361a19ac9b5abbe1e2832e77d0cf1`.
The captured compiler qualification contains 527 files and the candidate binds
92 source inputs. Saved-report verification and a guarded reread complete with
zero compiler, loader or subprocess attempts during the guarded phase. The
candidate itself is not invoked.

`tests/disk_init_getcwd_owned_provider_binding_support.py` accepts four
existing reports: candidate, ordinary providers, VM frame and copy transfer.
It invokes their original verifiers rather than accepting labels or hashes
alone. It then reads and seals 25 complete objects (24 selected objects plus
the original copy object), checks 19 direct bindings and 37 candidate rel32
operands, and checks the ordinary providers' 10 internal relocations. It
requires the currently checked-in newfstatat source, its captured compiler
input and emitted object to agree; stale providers are refused.

```bash
python3 -I -S -B tests/disk_init_getcwd_owned_provider_binding_support.py \
  --candidate-report "$CANDIDATE_REPORT" \
  --ordinary-report "$CURRENT_ORDINARY_REPORT" \
  --vm-frame-report "$VM_FRAME_REPORT" \
  --transfer-report "$COPY_TRANSFER_REPORT"
python3 -I -S -B tests/disk_init_getcwd_owned_provider_binding_support.py \
  --verify-report "$SAVED_STRUCTURAL_REPORT"
```

This reader returns `STRUCTURALLY_BOUND` only for complete matching inputs.
It does not link an image, prove rel32 displacement ranges, close the VM frame's
transitive runtime imports or run any provider. The
[42-test suite](../validation/disk-init-getcwd-owned-provider-binding-20261221/README.md)
covers real object parsers against explicitly authored encoding fixtures and
mutations; full-report assembly mocks provenance and is labeled accordingly.
The exact candidate hash check rejects those fixture objects. No successful
current-provider integration is inferred from that suite.

After recovery, the combined 18 oracle-binding, 42 provider-binding, 23 source
and 34 build/readback tests pass: 117 tests, with all recovered inputs unchanged.
The first incomplete-source attempt is retained separately. The whole default
runtime and all guest acceptance obligations remain open.

## Read-only mixed-input selection and saved-report readback

`tests/disk_init_getcwd_owned_selection_support.py` selects existing inputs;
it does not restore a toolchain or compile an object. It requires the original
**64-object VM runtime build report**, the owned-getcwd candidate compile
report, the current ordinary-provider report and the renamed-transfer report.
The VM-frame report is taken from the original runtime's `vm_frame_report`
receipt unless supplied explicitly. An explicit report must describe the same
retained VM frame, not a replacement object.

Run from the repository root with paths to complete, existing reports:

```bash
python3 -I -S -B tests/disk_init_getcwd_owned_selection_support.py \
  --original-report "$ORIGINAL_VM_RUNTIME_REPORT" \
  --candidate-report "$CANDIDATE_REPORT" \
  --ordinary-report "$CURRENT_ORDINARY_REPORT" \
  --transfer-report "$COPY_TRANSFER_REPORT" \
  > "$SAVED_SELECTION_REPORT"
python3 -I -S -B tests/disk_init_getcwd_owned_selection_support.py \
  --verify-report "$SAVED_SELECTION_REPORT"
```

To supply the VM-frame report explicitly, add
`--vm-frame-report "$VM_FRAME_REPORT"` to the first command. The CLI emits JSON
on stdout; the shell redirection, not the selector, saves that output. Choose a
new output path that is not any source, snapshot, object or input report.
`--verify-report` cannot be combined with input-report arguments. Original
receipts must still match their recorded paths and complete bytes; moving a
build or rewriting historical receipts is not a substitute for valid current
evidence.

The selector reuses the original VM runtime `verify_build`, all four provider
report verifiers and the existing provider-binding reader. It also checks the
transfer against the original kernel context and requires the ordinary
compiler qualifications to match the retained runtime. The candidate is
projected into the frame interface before calling the existing input-selection
routine. The old caller's **35-call** runtime verifier is not reused: the owned
candidate retains **19 imports and 37 external call sites**, including 17
ordinary and two privileged direct imports.

The intended selection inventory is:

| Input class | Selected objects | Rule |
| --- | ---: | --- |
| Original VM runtime | 64 | Preserve every object, its complete bytes and its order, including the original VM frame |
| Additional ordinary providers | 11 | Select from the 21-object ordinary graph after the ten permitted shared matches |
| Owned-getcwd candidate | 1 | Require the exact owned candidate rather than the old caller |
| Renamed checked transfer | 1 | Retain the binding to its original, unrenamed copy object |
| Total selected inputs | **77** | **64 + 13**, where the 13 additions are 11 ordinary objects plus the candidate and transfer |

Deduplication is limited to the existing **ten-export shared allowlist**.
Each match requires a unique ordinary export, the exact SHA-256 and equality
of the **complete object bytes** with one retained object. Equal text sections
alone are insufficient. No other export collision, duplicate path or path
alias is admitted. Selected direct-provider bindings point to the retained
paths when a shared ordinary object is deduplicated.

The selection pass seals 88 distinct evidence paths: the 64 original objects,
21 ordinary objects, candidate, renamed transfer and original transfer object.
The ten redundant ordinary copies and the original transfer proof object are
not additional selected inputs, leaving 77. These seals last only for this
structural readback; they are not admission of an image to a native linker.
The provider reader's separate 25-sealed/24-selected inventory is preserved.

Source manifests, captured source copies, original report receipts and object
identities are retained and reread. The current newfstatat source, captured
compiler input and object must still agree. Saved-selection verification
rebuilds the result from the original reports and compares canonical JSON
bytes, not Python's permissive value equality. Boolean values cannot stand
in for integer counts, and modified results or qualification claims are
rejected. Changes to original inputs, including report whitespace, invalidate
the saved selection evidence rather than being silently normalized away.

### Offline regression and qualification boundary

The dedicated workflow retains the existing **23 + 34 + 18 + 42 = 117** tests
and includes **67 selection tests**, for **184 offline test cases** in those five
suites. It also retains the deterministic author check and invokes the
selection CLI with `--help`. The 67-test suite exercises normal selection,
implicit and explicit VM-frame reports, JSON stdout, saved-report rebuilds,
stale newfstatat, the old caller, missing inputs, path/export collisions,
boolean/integer confusion, altered claims and input changes during readback.

The [real-report type preflight repair](../validation/getcwd-owned-type-preflight-20261221/README.md)
recognizes 36 exact boolean-declaration paths in three original schemas while
retaining strict numeric counts and all original provenance verifiers. Five
real native-build reports passed this type-only preflight. It adds no native
or guest execution credit.

Successful selection fixtures use synthetic ELF bytes and explicitly mocked
compiler provenance while retaining real object parsers, sealed snapshots and
the selection routine. The exact candidate identity check rejects these
fixtures when it is not mocked. Consequently these tests and CLI-help checks
provide **zero native compilation, prelink, link, load, candidate-execution or
guest-qualification credit**. The offline workflow does not manufacture or
select a genuinely qualified 77-object runtime from its fixtures.

Successful selection status is only `STRUCTURALLY_SELECTED`. Compiler,
prelinker, linker, loader, subprocess, native-call, actual-privileged-call and
guest-execution counts for the selection operation remain zero. Native
prelink, mixed-profile qualification, linked-image, runtime, guest and default
integration claims remain false; `full_linux_acceptance=HOLD`. The existing
**default 101-object graph is unchanged**. The 77-object inventory describes
the checked selection contract, not a claim that real current-provider
integration, owned-copy execution or guest acceptance has succeeded.
