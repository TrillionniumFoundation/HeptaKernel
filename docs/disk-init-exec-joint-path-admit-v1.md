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

## Later compiler and execution observations

The same 69895-byte HIA was subsequently compiled twice by the original selected user-views compiler. Both actual calls exited zero with empty stderr and identical complete 55568-byte objects, SHA-256 `a176a37b830c1d79092612d3c8b35aa1b4fc3616a101581ffea501e0cba4e3c0`. The complete compiler bytes and process evidence are retained in [the compiler checkpoint](../validation/exec-joint-path-admit-v1-20261231/compile-checkpoint/report.json).

The first composed source smoke failed under the original shared 20M instruction scope. A subsequent positive smoke passed under a new scope that retains 20M inside each complete original entry and an independent wrapper limit; the actual whole chain used 23,969,294 instructions. This does not turn the original 20M failure into a pass. The final 24-case campaign was interrupted by executor key change, and its owned directory disappeared. Complete case bytes were not archived before that loss. [The recovery checkpoint](../validation/exec-joint-path-admit-v1-20261231/recovery-after-executor-loss/README.md) distinguishes the fully retained compiler artifacts, actual positive-smoke observations, original failed stderr, and the full-suite unknown result. New runtime or complete-graph qualification is not claimed.
