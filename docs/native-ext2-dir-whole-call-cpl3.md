# Whole-call getdents64 through real CPL3 capture and return

This increment connects the existing [whole-call HIA coordinator](native-ext2-dir-whole-call.md)
to the original Kernel IRET and Capture terminals in an isolated PC/Q35 guest.
One actual user `SYSCALL` can traverse multiple private 4,096-byte and 64-record
stages before one architectural return. The user program stores the registers
actually returned by Capture; expected results are never supplied to that
program.

The clean R2 cohort passes all ten selected cases on both PC and Q35. Strict
saved replay rechecks every retained guest and stack proof without new native
execution, and 28 synthetic trace corruptions are rejected. The current
applicability metadata and saved-proof comparisons are bound to that new cohort.

This closes a selected real-CPL3 continuation boundary. It does not select a
new default runtime or complete the repository's full Linux rewrite target.

## Evidence cohorts — 2026-12-23

These campaign paths are under `build/whole-call-cpl3/`.
The [publication qualification](../validation/native-ext2-dir-whole-call-cpl3-20261223/qualification-r2.json) binds the current source cohort and complete report identities.

| Report | Observed status | Exact scope |
| --- | --- | --- |
| `entry-r1/report.json` | PASS | Ten actual original HIA terminal compilations; original Capture/IRET and syscall-start qualification |
| `graph-r1/report.json` | COMPILED | 24 graph compilations plus the ten current-cohort entry compilations; 15 linked native objects |
| `native-r2/report.json` | PASS | Fresh complete ten-case matrix on PC and Q35 with per-case applicability metadata |
| `saved-r2/report.json` | PASS | 20 saved guests, 432 native returns and all ten full stack/transport/initial-IRET proofs rechecked; zero new compiler, gate, native or guest executions |
| `controls-r2/report.json` | PASS | All 28 saved-trace mutations rejected; zero new native calls or guests |

R2 records **20 actual guest boots, 432 directly observed normal native
returns, 82 real Capture entries, 62 public user returns, 20 initial native
IRET entries, 106,532 sector reads and 882 returned directory records**. The
82 captures include one final completion syscall per guest. Nested provider
calls are not independently instrumented or added to the direct-return count.
Complete root comparisons cover 871,557,120 bytes, including guards. All guest
disks remain unchanged and all guests run without networking or injected
providers. The ordinary admission gate has one separate Core compilation and
one gate call; these are not guest or directory calls.

### R1 applicability-label correction

R1's observer unconditionally reports
`large_count_single_call_equivalence=true`. The independent case definitions
set that flag to `false` for the four fault, shared-cursor and error-ordering
families below. Their individual transactions still check independently
predicted returns, filesystem cursors, records and complete physical effects;
the unconditional summary label overstates the kind of coverage they provide.

The four families must therefore be credited to their explicit public-effect
checks, not to the six-case flat-record large-count comparison. R1 reports and
captured inputs remain immutable. R2 freshly executed the complete matrix with the corrected per-case flag and
explicit saved-proof field comparisons. Its saved replay and corruption
controls pass independently of the older R1 reader.

## Published raw evidence

The [capsule receipt](../validation/native-ext2-dir-whole-call-cpl3-20261223/real-cpl3-r2/archive-receipt.json)
and [independent streaming readback](../validation/native-ext2-dir-whole-call-cpl3-20261223/real-cpl3-r2/stream-readback.json)
bind 7,930 members and 1,828,352,212 original payload bytes. The archive is
31,272,056 bytes in 16 parts, with SHA-256
`5b21030b84fd8c9c2dfb0d76c0400e16a0eb9135ab3955856b5880e3f730ad3c`.
It retains all five qualified run trees, original command logs, frozen inputs
and the seven required compiler profiles. QEMU is referenced by exact member
identities to its already-published capsule; Python/binutils remain inventoried
host dependencies. Original absolute paths are preserved in the receipts.

From the capsule directory, `python3 -I -S -B package_evidence.py assemble
--package .` reconstructs the archive, and `python3 -I -S -B package_evidence.py
verify --package .` checks the complete retained bytes without native execution.
`dependency-aliases.json` identifies retained source copies for the original
entry report's repository-relative paths.

## Actual execution and ownership boundary

The [fixture](../tests/fixtures/ext2_dir_whole_call_cpl3.S) reads its complete
image through native read-only virtio-blk, initializes the directory owner and
installs the original syscall-start implementation. Original native IRET enters
the generated user program. Each `SYSCALL` enters original Capture, which
constructs the actual 160-byte frame and calls the callback.

The callback copies that frame into the disjoint raw root, invokes HIA
whole-call begin, and follows its probe/copy/replay actions until COMPLETE.
Only COMPLETE copies the final frame back into Capture's actual stack frame.
Capture restores the machine state and executes its original SWAPGS/IRETQ
return. The next actual capture observes the user's return-register stores;
the completion syscall proves the final return. Intermediate native stages
must preserve the original raw frame, including high syscall-number, descriptor
and count bits.

This first increment still uses assembly to dispatch the internal stage
actions. The whole-call HIA source owns the retained request, continuation
state, predecessor binding and final publication. Moving the entire dispatch
loop into a single HIA entry is a separate successor and is not credited here.

The fixture retains exclusive stable roots: `raw[160]` at `0x2f0000`,
`system[122880]` at `0x280000`, and `owner[1336192]` at `0x1100000`. Six complete
physical user pages, six complete paging pages, root guards, image bytes,
loaded native text and generated stimulus bytes are observed. The coordinator
uses the existing `system[80640:80768]` outer state. This fixed ownership and
mapping arrangement does not establish dynamic process residency, concurrent
ownership or general user-memory fault recovery.

## Cases and independent public expectations

Every row runs on both boards. Results and user-call counts below are per board
and were observed in R2. Positive results are byte counts; negative results are
Linux errors. Each complete record sequence is independently compared with the
flat filesystem records, including cookies across deleted records and block
boundaries. All selected directory walks reach EOF.

| Case | User calls | Public results | Boundary checked |
| --- | ---: | --- | --- |
| `whole-real-root` | 2 | 11,184; 0 | 81 records in one public call; multiple byte and record stages |
| `whole-65-records` | 2 | 1,560; 0 | One call crosses the 64-record limit |
| `whole-129-records` | 2 | 3,096; 0 | One call crosses two record limits; original high count bits remain bound |
| `whole-over-4096` | 2 | 6,720; 0 | 24 long-name records exceed the private 4,096-byte stage |
| `whole-exact-count-cookie` | 3 | 1,536; 24; 0 | Exact capacity stops after 64 records with the actual next-live filesystem cookie |
| `whole-small-remainder` | 3 | 1,536; 24; 0 | Count 1,537 leaves an unusable one-byte remainder |
| `whole-NUL-fault-before-body-retry` | 4 | -14; 24; 56; 0 | First NUL refusal, exact partial header effects and retained-cursor retry |
| `whole-partial-second-NUL-retry` | 3 | 24; 56; 0 | First complete record survives the second name's NUL refusal |
| `whole-cross-page-shared-cursor` | 4 | 24; 32; 24; 0 | Mapped page crossing and a real duplicate descriptor sharing its open-description cursor |
| `whole-errors-before-complete-retry` | 6 | -9; -14; -22; -22; 80; 0 | Bad-FD ordering, read-only destination, signed low-32 count and complete retry |

The first six rows use unbounded flat-record public predictions. The final
four use explicit independent result/cursor/record predictions in
[the case module](../tests/ext2_dir_whole_call_cpl3_cases.py). Both are combined
with the independent stage model and complete observed-root comparison.
The count rule retains the original signed-low32 interpretation; it does not
reinterpret arbitrary 64-bit counts as positive capacities.

Across internal batches, the next record updates the preceding batch's last
`d_off` through the versioned field planner. The observer checks one final
cookie patch for a positive public result and exactly one result publication
per user call. The private 4,096-byte and 64-record limits remain enforced;
they no longer define the public return boundary for a larger valid request.

### Exact partial writes before EFAULT

In `whole-NUL-fault-before-body-retry`, the destination is `0x40007fec`, twenty
bytes below the unmapped boundary at `0x40008000`. Ordered scalar stores write
exactly 19 bytes: little-endian inode 11, `d_off` 12, record length 24 and type 8.
The NUL store at the unmapped boundary is refused before the name body. The
byte at `0x40007fff` retains its original poison.

The public result is `-EFAULT`, zero complete records and cursor 12. The
independent check permits precisely that 19-byte header and requires every
other physical byte to equal its pre-call value. There is no claim that EFAULT
rolls back all prior stores. Subsequent calls return 24 and 56 bytes, reaching
cursors 1,036 and 2,048 and completing the three live records. These are actual
terminal usercopy refusals caused by the supplied mappings, not synthetic
provider faults or qualification of arbitrary hardware exception handling.

## Linked graph, stack and reproducibility

The graph retains 15 native objects and the original profile-specific loaders.
Its nine-object ordinary subgraph passes the original gate with 19 metadata
records and seven relocations; this does not claim that the ordinary gate
admits the mixed-profile image. The complete native text, direct-call bindings,
ELF64/ELF32 allocated bytes and loaded guest text remain bound.

All ten R2 linked-image stack proofs pass: the largest native chain is 35,368
bytes; the exact Capture/callback transport adds 248, producing a 35,616-byte
peak. The unchanged threefold margin, 64-byte guard and 4,096-byte reserve
require 111,008 bytes inside the original 262,144-byte stack. Control-flow joins
and the callback loop prove that successive stages do not accumulate stack.
The original initial-IRET path separately peaks at 888 bytes. These are normal
synchronous path proofs; arbitrary IRQ/fault stacks are outside their scope.

The [new workflow](../.github/workflows/native-ext2-dir-whole-call-cpl3.yml)
retains seven original locked compiler bootstraps, the original ten-entry
preparation, the complete graph, all ten cases on both PC and Q35, execution-free
saved replay and observer controls. It retains raw commands and partial
evidence on failure. Its source capture includes the new runner's complete
closure plus the workflow and helper. Local workflow/logger/archive controls
are separate from hosted execution; no GitHub Actions pass is claimed.

The explicit Make targets are `native-ext2-dir-whole-call-cpl3-entry`,
`native-ext2-dir-whole-call-cpl3-graph`, `native-ext2-dir-whole-call-cpl3`,
`native-ext2-dir-whole-call-cpl3-verify` and
`native-ext2-dir-whole-call-cpl3-controls`. Paths and fresh output directories
are configured in [the Make fragment](../tools/ext2_dir_whole_call_cpl3.mk).

## Relationship to the full rewrite blockers

The [coverage ledger](../compatibility/coverage.json) and
[full-target blocker map](full-hia-rewrite-blockers-20261223.md) retain the full
pinned Linux scope. This increment narrows the `linux-user-abi` and
`vfs-filesystems` integration edges by adding actual captured whole-call
directory output, private-stage continuation and user-return observation. The
syscall 217 obligation remains `IN_PROGRESS`; no whole-system gate is closed.

[The default boot callback](../arch/x86_64/disk_init_callback_dispatch_boot.S)
still calls `native_disk_init_callback_observe`,
`native_disk_init_usercopy_frame` and `native_disk_init_callback_dispatch`. It does not route its syscall 217 path
through this fixture graph. Production remains runtime101 according to the
ledger. Default directory workspace/image/descriptor lifetime, whole-image
provider composition, shared process ownership and general filesystem behavior
remain open. The assembly stage-dispatch loop also leaves this increment short
of complete HIA target purity.

The ledger still records 17 pending whole-system gates, 422 pending syscall
obligations and 347 pending source-family obligations. These are obligation
inventories, not completion percentages. `inventory_complete=false`,
`full_rewrite_complete=false`, `default_runtime_integrated=false` and full Linux
acceptance **HOLD** remain unchanged.
