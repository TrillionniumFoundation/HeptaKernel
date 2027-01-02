# Parent-aware string openat with continuous native FD/OFD lifetimes

The new ordinary nine-object graph executes the complete original typed-openat
lifecycle through `native_ext2_typed_openat_string_v1`, then continues with real
nonroot `..` traversal, directory aliases, descriptor reuse, shared file cursors,
and positional reads. The local qualification returned **231/231 actual calls**:
the original **105** steps and **126** additional steps. Independent saved replay
and all **38** lifecycle/actual-receipt controls passed.

This is an ordinary process-buffer qualification. It does not perform a kernel
syscall, user-pointer capture, mounted filesystem operation, guest execution,
physical page operation, or default-runtime adoption. The interrupted exec
physical composition is outside this work. Full Linux acceptance remains HOLD.

## Source graph

The first seven complete HIA providers are retained without source edits:

| Role | Complete source |
|---|---|
| enumeration | `src/ext2_dir_fd_stat_enumeration_stack_v1.hepta` |
| owner | `src/ext2_regular_fd_read_dispatch_v1.hepta` |
| coordinator | `src/ext2_dir_emit_batch.hepta` |
| linear | `src/ext2_dir_linear.hepta` |
| snapshot | `src/ext2_dir_snapshot.hepta` |
| emitter | `src/linux_dirent64_batch.hepta` |
| read | `src/ext2_regular_read_owner_v1.hepta` |

The old pathname role is replaced with the complete, existing
`src/ext2_typed_openat_string_v1.hepta`. Its complete six-export
`src/linux_string_span_v1.hepta` provider is added. No replacement HIA resolver,
success stub, exported wrapper, or provider truncation is introduced.

The graph contains **9 objects, 18 exports, 27 ABI records, 9 external rel32
relocations, and 8,928 metadata bytes**. Every record remains ordinary contract 1.
The original eight-object graph and its original lifecycle files are unchanged.

The new builder binds the complete old builder SHA and checks that thirteen
general-purpose functions are byte-identical copies: source access, function
extraction, qualification, source snapshots/readback, deterministic compilation,
object inspection, complete text binding, sealed admission/linking, stack
analysis, command recording, artifact inventory, and local import discovery.
Their role tables refer to the explicitly declared new composition; old module
globals are not rebound.

The existing string author checks its full inverse to the parent-aware v2
source, the complete string provider, all retained functions, and the ABI.
Each of the nine sources is compiled twice with an empty PATH. The unchanged
24-object ordinary gate is compiled once and called once. The subject library
is linked from the same sealed object bytes admitted by that gate.

## Continuous matrix and independent expectations

There are three flows, for block sizes **1,024, 2,048, and 4,096**. Each flow keeps
four allocations alive for all **77** calls: immutable serialized ext2 image,
1,336,192-byte context, 4,096-byte captured pathname, and 4,096-byte output.
Every allocation retains both 32-byte guard regions and the same address.

The initial context is the original raw, unbound, empty FD/OFD table. The actual
native init entry establishes the live owner. A model-initialized owner is never
copied into a live allocation. Between calls, the caller changes only the
declared request fields and, for openat, the complete pathname buffer. Image,
owner header, canonical table, typed rows, mirror, and scratch are never reset.

The first 35 steps of every flow retain the original order, all four complete
input/expected-output buffers, and descriptor expectations. The only public
entry-name change in that prefix is the new string-backed openat export.
The old HIA pathname implementation is not reexecuted as a new control; the
preserved original plan and independent full-buffer expectations are checked
against the new prefix, and the new graph actually executes all of those steps.

The original image bytes already contain the real parent directory entries
inode 4 to inode 3 and inode 3 to inode 2. No image rewrite is required.

| Additional steps per flow | Operation and continuity checked |
|---|---|
| 36–38 | Open `/dir/nested`, duplicate the directory FD, close the original |
| 39–46 | Open `../leaf` through the surviving nested-directory alias; read, dup, shared-cursor read, pread, close, EBADF, and continued alias read |
| 47–52 | Reuse the closed FD and freed OFD with another `../leaf` open; check generation advancement and cursor zero; dup2 replaces the independent open and resumes the retained shared cursor |
| 53–59 | Open the real parent directory with `..`; duplicate and close directory aliases; open/read `leaf` through the surviving parent alias |
| 60–64 | Reject the closed nested dirfd; open root through another real nonroot `..`; open/read `dir/nested/../../file`; reject a regular-file dirfd |
| 65–69 | Empty pathname and missing NUL fail with live owner unchanged; `../file` ignores the bytes after its first NUL; read and close the resulting file |
| 70–77 | Close remaining aliases, preserve double-close EBADF behavior, reopen `/dir/nested/../leaf`, verify cursor zero and advancing generations, close and reject a subsequent read |

The exact returned entry totals are:

| Entry | Per flow | Total |
|---|---:|---:|
| `native_ext2_dir_fd_init` | 1 | 3 |
| `native_ext2_typed_openat_string_v1` | 23 | 69 |
| `native_ext2_dir_fd_dispatch` | 53 | 159 |
| All returned calls | 77 | 231 |

The new reference uses authored parent edges `2→2, 3→2, 4→3` and logical file
payloads established before ext2 serialization. A separate raw-image parser
checks the parent traversal and publication result. The retained independent
tuple-state owner and read/pread models calculate the entire next context and
output. Neither actual observations nor HIA results supply expected values.

Every negative pathname return preserves all four buffers. Failed read behavior
and failed close behavior follow the complete retained dispatcher oracle.
Specifically, a repeated close may write the original reply/scratch region
while leaving the canonical owner unchanged. Those bytes are compared against
the independent oracle; the test does not incorrectly require all failed
dispatcher calls to be wholly write-free.

## Admission, actual loading, and saved replay

Before subject loading, the reader checks the original source/profiles, original
gate compiler object and source lock, complete gate output, bundle bytes,
ordinary ELF restrictions, all symbols, every text byte after its declared
rel32 modifications, concatenated metadata, and the complete stack proof.

The subject is loaded once through a sealed memfd. All eighteen export addresses
must agree on one load base. The complete resident text must match the validated
ELF in the inode-bound read/execute mapping. The same sealed file remains open
through all calls; the file and loaded text are rechecked after the campaign.
The three called entries receive only the four ordinary caller-owned buffers.

Each call has separately flushed begin/return events and a persistent
call-progress record. Observations preserve full caller-before bytes, permitted
patches, full entry inputs, all four full returned roots, both guard sets,
allocation identities, raw u64 return, and decoded descriptor facts.
Content-addressed XZ blobs retain the actual bytes.

Saved mode recomputes the complete independent plan and state transitions and
checks every original observation and event, address continuity, patches, full
roots, guards, descriptors, source snapshots, gate evidence, linked and loaded
text, and stack proof. It performs **zero new HIA compiles, gate calls, subject
calls, or library loads**. Its two permitted objdump decoder processes are
recorded explicitly.

The semantic controls update the modified blob identity before checking
rejection. They cover validly re-encoded FD generation, OFD generation, cursor
and cloexec changes; read data, image and captured-suffix corruption; owner
changes on pathname refusal; and truncated high bits of negative u64 results.
The retained controls also reject missing/extra calls, missing returns, forged
counts, owner discontinuities, replaced allocations, hidden caller patches,
wrong exports/arguments, guards, and loaded-library receipt changes.

## Actual local qualification

The successful graph was built under Python 3.14.4 using the same released,
pinned Core, Views, and Disjoint compiler bytes. Its actual native/saved readers
ran under the already installed **Python 3.12.3**:

- Interpreter: `/usr/bin/python3.12`, 8,020,928 bytes,
  SHA256 `e50d468e8b0adfb05733f5b87b3cff34829c4a8c1aea50c865aa8bdfe4bb150f`.
- Complete graph build: **43.9904 s**, **18 subject HIA compiler processes +
  1 Core gate compiler process**, **1 actual native gate**.
- Actual subject campaign: **60.1976 s**, **231 returned calls**, **1 admitted
  subject library load**.
- Independent saved replay: **54.3198 s**, **231 original returns checked**,
  **0 new subject calls/library loads/compiles/gates**.
- Lifecycle controls against the real report: **38 passed**, no skips,
  **27.3714 s**. These include the same 34 model/synthetic controls already
  passed before the actual run, plus four real-receipt controls.
- Core restoration controls: **13 passed**; actual exact-pair restore and
  verify-only both passed without compilation or subject execution.
- Source freeze: **394 distinct project inputs** in the union of the 389-file
  graph closure and 203-file lifecycle closure. They were unchanged before and
  after all successful stages.

The native/saved run reused the exact successful fresh graph from the prior
build attempt. It did not recompile that graph or repeat its gate. The native
driver therefore separately records **19 original graph compiler processes /
1 original gate** and **0 new compiler processes / gates** in that driver.

All **18/18** export stack analyses passed under the original policy
`3 × (export bound + 8) + 4096 ≤ 65536`.

| Entry | Export stack bound | Required bytes under original policy |
|---|---:|---:|
| init | 8,392 | 29,296 |
| dispatch | 18,536 | 59,728 |
| string-backed openat | 20,056 | 64,288 |
| Worst of all eighteen: `native_ext2_dir_owned_replay` | Complete analyzer proof retained | 65,104 |

The fixed capacity and policy were not changed.

All local paths below are relative to
`/home/qian-qi/heptakernel-945ef59a0b3c/`:

| Original report | Bytes | SHA256 |
|---|---:|---|
| `ext2-string-lifecycle-build-r2/report.json` | 1,201,625 | `7b18bbe086a1fc6bc7491874d5fe02e277769a0f7733b19c4bb311573464a5c3` |
| `ext2-string-lifecycle-native-r3/report.json` | 448,135 | `37321fb36f72651f26e3e2cbbb3550af257207a85732faf4074fbc53770acc13` |
| `ext2-string-lifecycle-saved-r3/report.json` | 276,954 | `8294251cad723dac76ad558bae52c82fced0f76ee29fc63a909da4b5a3975f51` |
| `ext2-string-lifecycle-driver-r3/report.json` | 16,683 | `343c256a2c80078971e6740cf030c6839b397013a26525e768754292d513d345` |
| `ext2-string-lifecycle-python-r2/report.json` | 1,842 | `bb394d259fb4be317228d5e0afa4edcb73577b0f671fae74f410c6e89be1b3b3` |
| `ext2-string-lifecycle-core-r1/report.json` | 3,494 | `588aaf810954d74bb8932dcb80faccebf8dbb5a4ccde1519e6b6478732fdc3bd` |

The linked subject library is 502,208 bytes, SHA256
`eacb234dfc073a7fb00e710c48a4b6934fd728cac2def1b86eaab3c37d702b7f`.
The complete native and saved evidence, source snapshots, profile inputs, and
earlier failures are preserved with the separate delivery archive and verified
member index. The archive is project/toolchain evidence, not a complete host OS.

### Preserved unsuccessful attempts

The initial pure check rejected a newly over-broad model assertion on the old
double-close scratch behavior. The complete initial four-file snapshot and
failure remain in `ext2-string-lifecycle-python-r1`. The corrected model passed
before any subject execution.

The first build stopped before compilation because the general 13-profile
restoration did not include Core's original `bootstrap-report.json`. The exact
2,235-byte historical receipt was recovered from the existing pinned ordinary
capsule; its SHA256 is
`70c289633b8c2c4d05205575800881068a549458f8bbcf983638858485a4935c`.
The original receipt, including its original paths and qualification limits,
was not rewritten. The compiler is the original 673,903-byte binary with SHA256
`87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54`.

The next build completed, but the Python 3.14 native reader stopped before
subject loading because its permitted objdump Popen produced an additional
`os.posix_spawn` audit event rejected by the old host barrier. The entire old
barrier was retained. Running the same graph and unchanged source through the
existing Python 3.12 installation passed. Both failed attempt directories and
their original statuses remain preserved; neither is relabeled PASS.

## Reproduction

Use a fresh absolute working directory outside the checkout and Python 3.12.
The old qualifier requires Core's original bootstrap receipt adjacent to its
binary. Either an existing complete original ordinary tool restoration or the
new exact-pair restorer supplies it. The latter never modifies an existing
profile and explicitly does not claim to restore the entire old bootstrap tree.

Example from the repository root:

~~~sh
EXT2_STRING_WORK=/absolute/fresh/ext2-string-lifecycle
mkdir -m 700 "$EXT2_STRING_WORK"
mkdir -m 700 "$EXT2_STRING_WORK/tmp"
export TMPDIR="$EXT2_STRING_WORK/tmp"

python3.12 -I -S -B tests/test_ext2_typed_openat_string_v1_lifecycle_controls.py
python3.12 -I -S -B tests/test_restore_hia_core_bootstrap_receipt_v1.py

python3.12 -I -S -B tools/run_ext2_dir_fd_stat_enumeration_v1_ci.py \
  --restore-tools --output "$EXT2_STRING_WORK/tools"
python3.12 -I -S -B tools/restore_hia_core_bootstrap_receipt_v1.py \
  --output "$EXT2_STRING_WORK/core"
python3.12 -I -S -B tools/restore_hia_core_bootstrap_receipt_v1.py \
  --verify-only "$EXT2_STRING_WORK/core"

python3.12 -I -S -B tests/ext2_typed_openat_string_v1_lifecycle_build.py \
  --core-compiler "$EXT2_STRING_WORK/core/core/native-compiler-rebuilt-2" \
  --views-compiler-dir "$EXT2_STRING_WORK/tools/qualified-tools/views" \
  --disjoint-compiler-dir "$EXT2_STRING_WORK/tools/qualified-tools/disjoint" \
  --output "$EXT2_STRING_WORK/graph"

python3.12 -I -S -B tests/ext2_typed_openat_string_v1_lifecycle.py \
  --graph-report "$EXT2_STRING_WORK/graph/report.json" \
  --output "$EXT2_STRING_WORK/native"

python3.12 -I -S -B tests/ext2_typed_openat_string_v1_lifecycle.py \
  --verify-only "$EXT2_STRING_WORK/native/report.json" \
  --output "$EXT2_STRING_WORK/saved"

python3.12 -I -S -B tests/test_ext2_typed_openat_string_v1_lifecycle_controls.py \
  --native-report "$EXT2_STRING_WORK/native/report.json"
~~~

### Complete CI source closure and evidence preservation

The dedicated workflow is
`.github/workflows/native-ext2-typed-openat-string-v1-lifecycle.yml`. It uses
Ubuntu 24.04's explicit Python 3.12 entry and the original pinned checkout/upload
actions. Its two identical trigger lists contain **402 exact paths**: the full
**394-source union** from the actual graph/native/saved reports, the original
27 trigger inputs, and the additional restoration/workflow inputs. No directory
glob substitutes for the observed dependency set. The workflow is JSON-form
YAML so its own exact input list can be read with the Python standard library.

Before running the pure controls, restorers, compiler, or native subject, the
workflow copies every declared input into a private `source-before/` tree and
records its absolute source path, byte count, complete SHA256, and permission
mode. Copies retain the original modes and are read back in full. This captures
the checkout's actual modes; it does not assume that Git preserves a local
0600 mode as anything other than its ordinary checkout mode.

The final check compares every current input and every saved copy against that
initial inventory. It also requires every graph, native, and saved
`source_inputs` member to belong to the before-execution set and to match its
initial bytes and any reported mode. All three child snapshot trees must
contain those exact complete bytes and modes. A new dependency outside the
declared set, a missing receipt, a source-byte change, or a mode change fails
the check. The complete source postcheck runs in the finalizer even if an
earlier qualification assertion fails.

The original qualification sequence is retained: **19 HIA compiler processes,
1 native gate, 231 subject calls, 231 saved observations with zero new subject
calls or library loads, 38 real-report lifecycle controls, and 13 Core
restoration controls**. The original host execution barrier remains unchanged,
including its restricted objdump execution path. The change does not add native
execution or relax the Python 3.12 requirement.

The archive step has an explicit step identity. Only a successful, complete
archive/readback permits the verified archive and index upload. If that step
fails, a separate diagnostic upload preserves the raw work directory and any
partial archive/index. Such a diagnostic upload is not a mode-preserving
restoration qualification. The existing archive producer checks every member's
complete bytes, size, permission mode, SHA256, and Git blob identity.

The revised JSON/YAML, all **eight shell scripts**, and all **three embedded
Python blocks** were statically checked. A data-only check used the actual
389-source graph report and both 203-source lifecycle reports to verify the
394-source union, the 402-path before/after snapshot, and every child's saved
input bytes/modes. No HIA compiler, native subject, or guest was rerun for this
CI revision. Hosted execution remains a separate result.

The original eight-source delivery and its CI/document versions remain
preserved in `ext2-string-lifecycle-delivery-r1/raw-evidence.tar.xz`:
**2,366 members**, **7,762,520 bytes**, SHA256
`eef77cbd19c1f33b6bd5d0cde96f8eff8837bcf1d35b14f56c4929e59f84376a`.
The pre-revision workflow was 12,645 bytes, SHA256
`ff2e6d729446029545c8f3417ecdf490263bb0e3742ea9ad8cc68ebdef443b1e`;
the pre-revision document was 15,975 bytes, SHA256
`70f3c5d85b1ef67809353a36766371f6441671e6b71e3318472feb5cd9ea8845`.
Both also have separate byte-for-byte backups in the CI review directory.
The six executable/reference/restoration source files and all original reports
retain their qualification identities.

## Independent hosted execution

Clean GitHub run
[53320436237](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/53320436237)
passed at commit 6d5ac4e07787f5d4035ffad1ea3a06d4760a58af.
It freshly compiled the nine-object graph with 19 HIA compiler processes and
one native gate, passed all 18 original stack proofs under the unchanged
65,536-byte capacity, and completed all 231 continuous ordinary calls.
Saved replay checked all 231 observations with no new subject call, library
load, HIA compile or native gate.

The job passed the 34 pure tests, 38 post-native receipt-control tests and
13 Core restoration controls. Its source-pinned final check verified all
402 workflow inputs before and after execution and every graph/native/saved
source snapshot. The complete archived evidence independently reread
**1,776 members**; its tar.gz contains **6,310,736 bytes**.

GitHub artifact **18475163483** contains **6,466,458 bytes**, with digest
`6f98a4c59e0536c9045f8ef505695c4f7fa3ffad484f820e9017b6b8d5c93ccf`.
The complete job log and run/job/artifact metadata are retained. Raw child
reports remain in the hosted artifact; this publication does not claim a
separate local download or re-execution of that binary artifact.
The [hosted receipt](../validation/native-ext2-string-lifecycle-hosted-20270102/passed-53320436237.json)
records the exact source, successful steps, counts and evidence boundary.

## Remaining integration boundary

This closes the ordinary parent-aware string-openat/continuous-FD lifecycle
combination. The actual live inputs are owned test-process buffers. Production
user-pointer capture, device-backed runtime pathname routing, kernel caller
integration, and full Linux filesystem semantics still require their own
explicit source graphs and actual qualifications. Existing standalone v2/string,
old v1 lifecycle, device-directory, and interrupted exec evidence retain their
original scopes.
