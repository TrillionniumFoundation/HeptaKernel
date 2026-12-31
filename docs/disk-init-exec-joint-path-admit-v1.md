# Joint private admission and original rollback

`native_disk_init_exec_joint_path_admit_v1(raw:readbuf[160], context:mutbuf[122880], workspace:mutbuf[522800]) -> u64` connects the actual private joint caller to the complete bound-context gate. A zero return means that the private prepared packet, eight-frame lease, six data pages and two shadow-table pages passed the current complete gate under one exclusive ownership interval. It performs no hardware publication and is not installed as syscall 59.

The explicit `native_disk_init_exec_joint_path_admit_abort_v1(context:mutbuf[122880], workspace:mutbuf[522800]) -> u64` is the unchanged original explicit-abort function under a new export name. The entries use six and four machine words respectively.

## Actual import constraint and retained source

The existing caller exports contract-4 user-view metadata with privilege effects. The fixed user-view reader permits privileged imports only for the existing usercopy and VM-frame terminals; an arbitrary new privileged caller import is rejected. A contract-4 cleanup export also cannot be relabelled as an ordinary contract-1 provider.

The admission module therefore retains all 27 functions of the fixed joint caller. Only the original public entry and explicit-abort function names change. The author reconstructs the entire original header and every complete function and compares the result byte for byte with the original 68634-byte source, SHA-256 `17ac4ff12b5f777e99bebc96393ddd28e9e3c8ca7f8d399b7ad0985b6733315e`.

The original seven imports and exact privileged usercopy boundary remain unchanged. The only new import is the ordinary five-word `native_disk_init_exec_joint_bound_context_v1(u64,readbuf,readbuf) -> u64`, with read/trap effects. No allowlist, original reader or compiler profile changes.

## Ordering and current results

The new wrapper first invokes the retained caller with the original roots. It performs no payload read, write or borrow before that invocation. Consequently the original exact-extent and occupied-receipt refusal paths remain intact. Any complete nonzero caller result returns immediately without invoking the bound gate or adding another cleanup attempt.

After the exact current caller result is zero, the wrapper borrows the same complete context and workspace as read-only views and passes that current scalar to the full gate. Both loans end before returning or attempting cleanup. The gate runs exactly once.

A zero gate result returns zero. A nonzero gate result invokes the retained original explicit abort exactly once. If abort succeeds, the wrapper returns the complete original gate result. If abort refuses, the wrapper returns the complete cleanup result and preserves the original owner's authority according to its contract. No u64 status is narrowed or reconstructed from the observation record.

## Existing observation record

The wrapper creates no new receipt and performs no direct buffer writes. The original `HKXTC001` record at workspace[65536:65600] remains an observation of the original caller or explicit abort.

Successful admission leaves the original caller mask 7 and zero recorded result unchanged. Successful cleanup writes the original abort observation, mask 8 with abort/result zero, and revokes packet/binding READY. The outer admission return still carries the gate error. A failed explicit abort preserves the prior observation and authoritative lease; a current nonzero outer result cannot be replaced by an older READY or recorded zero.

The eight-frame lease remains unique in workspace[0:20480]. Copied receipts do not create extra ownership, and handoff of the authoritative allocation does not globally revoke byte copies. Resident, stable, disjoint roots and continuous exclusive nonreentrant ownership remain preconditions.

## Source checkpoint

The reproducible author was executed and then run with `--check`. Both actual Python source-author commands exited zero with empty stderr. The complete original caller inverse, exact import set, 28-function inventory, all source-block reachability and call closure passed. The emitted HIA is 69895 bytes, SHA-256 `2d05d7785ddc9bca67b85cb18aacd2c8425191e7a801d8341430d248c650ef7f`.

Actual HIA compiler, composed source/data and complete linked-graph stack qualification are pending at this source checkpoint. The expected replacement graph has 24 objects; its actual ABI, relocations, exports and bound must be independently observed. No old 22-, 21-, 18- or two-object bound is inherited.

Commands:

```sh
python3 -I -S -B tools/author_disk_init_exec_joint_path_admit_v1.py
python3 -I -S -B tools/author_disk_init_exec_joint_path_admit_v1.py --check
```

The exact original command arguments, stdout, stderr, exit values and input identities are retained under [the source checkpoint](../validation/exec-joint-path-admit-v1-20261231/source-checkpoint/report.json). No generated subject, guest, physical-frame access or hardware publication occurred.

The future terminal still owns original joint handoff, physical materialization, live topology and high-alias validation, TLB sequencing, current-MM consumer changes, old-resource settlement, restricted context publication and syscall-frame ownership. A private admission result is not a successful live exec transaction. Runtime qualification and default adoption remain false.

## Later compiler and source/data observations

The same 69895-byte HIA was subsequently compiled twice by the original selected user-views compiler. Both actual calls exited zero with empty stderr and identical complete 55568-byte objects, SHA-256 `a176a37b830c1d79092612d3c8b35aa1b4fc3616a101581ffea501e0cba4e3c0`. The complete compiler bytes and process evidence are retained in [the compiler checkpoint](../validation/exec-joint-path-admit-v1-20261231/compile-checkpoint/report.json).

The first composed source smoke failed under the original shared 20M instruction scope. A subsequent positive smoke passed under a new scope that retains 20M inside each complete original entry and an independent wrapper limit; the actual whole chain used 23,969,294 instructions. This does not turn the original 20M failure into a pass. The first full 24-case campaign was interrupted by executor key change, and its owned directory disappeared. Complete case bytes were not archived before that loss. [The recovery checkpoint](../validation/exec-joint-path-admit-v1-20261231/recovery-after-executor-loss/README.md) distinguishes the fully retained compiler artifacts, actual positive-smoke observations, original failed stderr, and the full-suite unknown result. New runtime or complete-graph qualification is not claimed.


## Completed replacement campaign

A new isolated v2 attempt ran the unchanged 24072-byte test, SHA-256 `5d3736665b85eea41c1ba8fdada06b4063462d43f52bea8792aa48b4d77009b6`, to actual exit zero. It completed 24 cases: 19 fixed-source cases and five source weakening controls. The complete [source/data capsule](../validation/exec-joint-path-admit-v1-20261231/completed-source-data/README.md) preserves all case roots, ordered writes, source inputs, original provider requests/replies, gate snapshots, cleanup snapshots and process streams.

| Observed work | Actual count |
| --- | ---: |
| Original PMM source interpretations | 200 |
| PMM boundaries, including one explicit refusal model | 201 |
| Complete bound-gate source calls | 12 |
| Canonical live-context source calls | 12 |
| Original explicit-abort source calls | 8 |
| Shadow-table source calls | 13 |

The 13 gate-entry attempts and nine abort-entry attempts exceed the actual completed calls by one each: the repeated-phase and unended-loan controls refuse before entering the respective source phase. Counts distinguish entry attempts from source interpretation.

The fixed cases cover exact extents, occupied authority, an inner caller failure, complete page and shadow-table gate refusals, full-width gate errors, successful original rollback, stale official metadata, an original provider refusal during cleanup, a subsequent busy refusal, explicit cleanup retry, and reuse after successful cleanup. The five weakened sources skip the full gate, skip cleanup, ignore cleanup failure, retain a gate loan, or repeat a phase. Every weakening is detected by its specific expected check.

The actual caller, joint owner, original PMM, binder, shadow tables, full bound gate and canonical live gate are interpreted from HIA. Only the established privileged-prepare top-level boundary remains a labelled current-root packet model. The same root, storage, active-loan map, ordered-write list and provider/event objects remain continuous across all phases.

The original interpreter's strict 20M instruction ceiling remains unchanged inside each complete phase, including every helper and recursive provider call. The new composition permits at most one retained-caller phase, one complete-gate phase and one original explicit-abort phase, plus a separate wrapper ceiling of 4096 instructions. Phase entry/exit counts, full instruction totals, root identities and loan states are retained. The successful full chain used 23,969,294 instructions: 7,691,389 in the caller, 16,277,891 in the complete gate and 14 in the wrapper. This larger, explicitly bounded composition scope does not reclassify the original shared-20M failure.

The test froze exactly 20 files from an isolated source root. It was not run from a full checkout: its existing recursive input collection would otherwise also see unrelated checkout files. The frozen original interpreter and fixture identities are verified before the test and again during evidence readback.

The archive contains 295 regular members and 145,274,345 uncompressed bytes. All member contents, order and modes were read back in 64KiB chunks, without allocating a full tar buffer or a duplicate extraction tree. The fixed restorer then independently consumed all eleven Git transport parts and verified the same complete member set with actual exit zero. Its archived files use mode 0600; the original observed file modes are recorded separately, while repository transport files remain ordinary 100644 Git blobs.

The first packaging attempt encountered Python 3.12's unsupported streaming-tar `preset` keyword. Its command, complete error stream, exact packer source and already-written evidence are retained in the capsule. The corrected packer uses a streaming LZMA file with a plain streaming tar writer. No HIA, test, interpreter, compiler profile or acceptance check changed.

The original shared-budget failure, the interrupted first full campaign and the successful replacement remain three distinct observations. Hardware publication, physical-frame access, generated-subject execution, guest execution, runtime qualification and default adoption remain absent. Complete linked-graph stack qualification is separate evidence; none of the earlier graph bounds is inherited here.
