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


## Separate 77-object image and guest candidate

The independent linker, `tests/disk_init_getcwd_owned_link_support.py`,
consumes the five real input reports and preserves the original 64-object
linked-image proof. It adds the eleven nonshared ordinary providers, the
owned caller and renamed transfer provider. It binds all 77 complete text
ranges, the 46 new external relocations, all 37 candidate call sites, and
every ordered/aligned `.hia.*` metadata section in both images. Linux sealed
snapshots cover the native objects, observer and linker script. All commands,
exit statuses, output streams, failures and timeouts are retained. Link
readback starts no compiler, linker or guest.

The fixed observer in `tests/fixtures/disk_init_getcwd_owned_boot.S` comes
from commit `f0974c2adb60015aa7fb902fad9ae24cb70af470` with exactly one call
target changed to `native_disk_init_getcwd_owned_frame`. Reversing that
substitution must reproduce the complete 22,728-byte original and its Git
blob. The author also checks the unchanged bounded linker. The default
observer is unchanged.

```bash
python3 -I -S -B tools/author_disk_init_getcwd_owned_boot.py --check
# Assemble the fixed observer in a fresh directory and retain both streams.
as --64 -o "$FRESH_GETCWD_OBSERVER/observer.o" \
  tests/fixtures/disk_init_getcwd_owned_boot.S \
  > "$FRESH_GETCWD_OBSERVER/assemble.stdout" \
  2> "$FRESH_GETCWD_OBSERVER/assemble.stderr"
python3 -I -S -B tests/disk_init_getcwd_owned_link_support.py \
  --selection-report "$SAVED_SELECTION_REPORT" \
  --observer "$FRESH_GETCWD_OBSERVER/observer.o" \
  --linker arch/x86_64/disk_init_boot.ld --output "$FRESH_GETCWD_LINK"
python3 -I -S -B tests/disk_init_getcwd_owned_link_support.py \
  --verify-report "$FRESH_GETCWD_LINK/link-report.json"
python3 -I -S -B tests/disk_init_getcwd_owned_guest_support.py \
  --link-report "$FRESH_GETCWD_LINK/link-report.json" \
  --qemu "$QUALIFIED_QEMU_WRAPPER" --qemu-binary "$QUALIFIED_QEMU_BINARY" \
  --output "$FRESH_GETCWD_GUEST"
python3 -I -S -B tests/disk_init_getcwd_owned_guest_support.py \
  --verify-report "$FRESH_GETCWD_GUEST/report.json"
```

The independent guest runner reassembles the pinned observer, requires
complete input-byte equivalence, and reconstructs every allocated observer
section and relocation in both final images. It retains the original boot
stack proof. The existing syscall-entry decoder derives the 160-byte raw
frame and 168-byte callback entry debt; the owned call graph must fit the
original 262,144-byte stack with the same three-times-bound plus 4096-byte
reserve. Historical descriptor geometry includes the original 48-byte
file-stat slot. The existing default-runtime proof is not altered.

The QEMU wrapper must equal the reviewed archive launcher byte for byte.
Its manifest, binary path, existing binary pin, loader, libraries, modules
and firmware are reread. The actual argv is bound to that wrapper, this
image, the actual disk, board, RAM and optional module; only the inherited
QMP socket descriptor varies.

Two ordinary ext2 user programs are generated after freezing all inputs.
Their 28 and 23 raw syscalls run on both PC and Q35, yielding 102 returns
and 58 getcwd calls. Full qualification requires 22 positive owned transfers
totalling 44 bytes and eight incomplete-plan refusals without prefix writes.
Cases cover initial, stack and anonymous pages, a physically noncontiguous
crossing, full-width sizes/addresses, zero/one capacities, readonly,
PROT_NONE, unmapped and incomplete spans, and retained descriptor/legacy
routes. Success writes precisely a slash and a NUL byte.

Owners derive from actual loader records through an independent allocator,
never from native allocation replies or PTEs. Observations compare all six
initial pages, predicted anonymous frames, full return registers, VFS state,
private request, copy plan, VM publication, immutable kernel bytes and the
whole disk snapshot. QMP only reads, stops, resumes and quits.

There are 27 offline image-link tests and 17 offline guest-preparation tests.
They use real binutils with explicitly synthetic provider objects; they run
no guest or native HIA. Compiler provenance and the original VM proof are
mocked only in the linker regression fixtures, which the unmodified real
candidate identity gate rejects.

Only four passing actual guest cases grant
`bounded_owned_getcwd_qualified`; `--smoke` cannot grant it. Saved replay
recomputes all observations and reruns only the host objdump stack decoder.
It starts no guest or compiler and rewrites no artifact. Default-runtime
integration, general Linux compatibility, supervisor fault recovery and the
unified mixed-profile gate remain false. Full Linux acceptance remains
**HOLD**.

## Actual 77-object owned-getcwd guest checkpoint (2026-12-21)

Fresh same-source input selection, image linking, all four actual guest cases
and saved-evidence replay now pass. The source-only and structural-only
sections above retain the scope of their earlier checkpoints. This checkpoint
adds bounded native guest evidence and leaves the default 101-object runtime
unchanged.

The candidate is the retained 131,928-byte object
`96e070400e34aee220d316183e8b1b95302361a19ac9b5abbe1e2832e77d0cf1`.
Its current providers and original 64-object ancestry were compiled from the
same frozen source tree. The selector retains all original report verifiers.
Its current 74-test suite also checks the exact schema paths of historical
boolean declarations and the original owner's richer object receipts; real
integer fields still reject booleans, and ordinary file receipts still require
complete path, byte count and hash identities.

| Actual observation | Retained result |
| --- | --- |
| Linked native objects | 77, complete original 64-object proof retained |
| Real guest executions | 4: PC A/B and Q35 A/B |
| System calls / complete returns | 102 / 102 |
| getcwd calls | 58 |
| Positive owned transfers | 22, exactly 44 bytes |
| Incomplete-plan refusals | 8, no prefix writes |
| Positive two-segment transfers | 4, including 2 physically noncontiguous |
| Error returns | 34 |
| Complete return-register bytes compared | 16,320 |
| Guest disk snapshots | Four complete 4 MiB snapshots, unchanged |
| Saved replay | PASS; zero new guests, zero compiles, no artifact rewrites |

For each board, A uses 64 MiB RAM, 1 KiB ext2 blocks and no module; B uses
32 MiB RAM, 4 KiB blocks and a 1024-byte module. Every program is ordinary
disk input generated after freezing the source, image, tools and qualified
QEMU chain. The final ELF32 carrier preserves every ordinary symbol record.
The only permitted width change is the exact historical `HIGH_ALIAS`
`SHN_ABS` constant, from `0xffff800000000000` to zero. Real binutils
regressions reject changed ordinary addresses and changed low bits of that
absolute constant.

The complete boot proof observes a maximum of 20,032 bytes and requires
64,192 bytes including the three-times bound and 4096-byte reserve, within
the original 65,536-byte boot stack. The owned syscall graph observes
59,752 native bytes plus 232 outer bytes: its required 184,048 bytes fit the
original 262,144-byte syscall stack. IRQ or fault recovery is not requalified.

The complete offline workflow was rerun on the final sources: **235 tests**
(23 source, 34 build/readback, 18 oracle-binding, 42 provider-binding,
74 selection, 27 link and 17 guest-preparation), both deterministic author
checks and all three CLI help checks pass. These offline tests grant zero
guest-execution credit; the four actual guests are recorded separately.

Retained remote evidence is under
`/home/qq/heptakernel-279157f5dc56/`:

- `getcwd-selection-full-preflight-r4/selection.json`:
  `1ae3b739eb348d9b8ad236bb5d1c16710df64d832d7e2984264c5a2144c7a942`.
- `getcwd-link-r4/link-report.json`:
  `2d69f6b077130ad9ecc11e28a29be90db33d56695c46c3599b1f8eff78bbbcb7`.
- `getcwd-guest-r2/report.json`:
  `ff556c27b3a117269106b4aab54d57d50e7502d63ec876cd87f36dcf347157f5`.
- `getcwd-guest-execution-r2/saved-replay.json` retains saved replay;
  `getcwd-owned-final-regressions-r1/` retains every offline command,
  exit status and output stream.
- `getcwd-independent-review-r1/report.json`:
  `4470d2cf6282beca59b92c85ff47fb50029b9ba0da333d9fdaec179353544182`.
  The independent read-only review binds 238 source inputs, 916 artifacts,
  169 QEMU files, 82 successful pmemsave replies and all 66 declared machine
  dumps, with no additional guest execution.

Earlier selection refusals and the initial carrier-symbol preflight refusal
remain separate retained attempts. No QEMU guest ran for that failed
preflight. The passing report sets `bounded_owned_getcwd_qualified=true`;
`runtime_qualified`, `default_runtime_integrated` and
`unified_mixed_profile_gate_claimed` remain false, and
`full_linux_acceptance=HOLD`. Mutable cwd, chdir, mounts, unreachable
directories, broader Linux coverage and integration into the current runtime
remain separate obligations.
