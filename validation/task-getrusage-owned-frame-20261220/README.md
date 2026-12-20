# Captured-frame owned getrusage: completed component evidence

This publication qualifies the additive native HIA captured-frame component and
its ordinary host observations. The complete six-object production graph was
compiled and inspected. The production privileged terminal was never loaded or
executed on the host. Full Linux acceptance remains **HOLD**.

## Implemented interface

The new export is
`native_task_getrusage_owned_frame(mutbuf160, readbuf65600, mutbuf5344) -> u64`.
It derives the low32 syscall number and selector and full64 destination from the
original captured frame. The owned transport function section is retained byte
for byte in the same module. The original frame adapter uses only deterministic
private renames. The exact three existing imports, compiler allowlists, ordinary
gates and existing providers remain unchanged.

Context contains the immutable272-byte accounting prefix, constructed request288
at272, original owned workspace4640 at560, adapter request16 at5200 and saved
frame128 at5216. Only raw RAX changes on a handled return; unhandled returns
preserve the complete raw frame. Owners and the accounting prefix are preserved.
Supplied coherent accounting, authenticated ownership and physical nonaliasing
remain caller obligations.

## Actual results

| Evidence | Completed result |
|---|---|
| Production build | Six objects, twelve identical-pair source compiles, all eight export graphs inspected |
| New caller source | 31,472 bytes; SHA25649057fd3f685fc028642680f99f082859b7fb8f26ac75e027aa52d59386e0ab7 |
| New caller object | SHA256c35f2c9782610488ea79c78d1016997dc543269e2cd474cf0c5e8f1fc3722a59 |
| Complete production text | 206,748 bytes; SHA256015c3d855d2c04265a0112d6e84d6b0f7efa305d5d11884ba7b7ca4adce1dad3 |
| Native host campaign | 125 cases, 128 attempts, 128 returns, 128 verified observations |
| Host graph split | 104 ordinary, 13 controlled planner, 11 controlled values |
| Handler dispositions | 54 handled, 53 internal refusals, 12 shape/version refusals, 9 unsupported syscalls |
| Published syscall results | 28 success, 21 EFAULT, 5 EINVAL |
| Ordinary terminal double | 54 entries, checked through private diagnostic state |
| Complete root comparisons | 9,030,208 payload bytes and 9,605,696 allocation bytes per saved before/after side |
| Stateful reuse | Nine root reuses; published RAX is retained for the next invocation |
| Admission observer controls | One valid synthetic baseline; seven alias/metadata refusals; zero invalid-alias native entries |
| Separate saved replay | PASS for all128 original observations; zero added subject entries |
| Source closure | 185 current files; all175 previously published source bytes unchanged |

The three host libraries contain the exact compiled new caller. Every host
library uses an explicit ordinary terminal double. Separate ordinary planner
and values doubles exercise full64 disposition handling. The original privileged
terminal object is excluded from every host library. Original provider and
adapter route totals in the detailed report are derived from the independent
model; controlled values and terminal route counts also have private diagnostics.
These counts do not represent additional external subject invocations.

Before and after each native entry the harness checks the frozen source manifest
and complete loaded text. It saves all three complete allocations, including
guards, together with ATTEMPT/RETURN/VERIFIED journals. Saved replay recomputes
the pure oracle, status classification, retained state, buffers, guards,
allocation admission, compiler identities, ABI rows, gate order, complete linked
text and stack records. Saved replay does not load the subject libraries.

## Stack qualification and remaining integration limits

The new caller requires **80,656 bytes** under the unchanged
`3 * (reachable stack bytes + 8) + 4096` rule. The explicit
`heptakernel.owned-syscall-transport-component-stack.v1` profile binds the
unchanged source declaration `syscall_stack: .skip 262144`. The ordinary and
values-double graphs also require80,656 bytes; the planner-double graph's maximum
is48,784 bytes.

**Standalone65,536 remains HOLD.** The source-bound262,144 reservation establishes
component graph feasibility only. The actual linked runtime image, complete
syscall caller, nesting and integrated stack ownership remain unqualified.
This publication does not activate the default callback ABI
`(mutbuf160,mutbuf4096,mutbuf122880)->u32`, acquire live accounting, authenticate
current-task authority or prove physical nonaliasing.

Partial-transfer host observations cover full64 statuses and retained
scratch/diagnostic state. They do not execute the real user-memory transfer.
Already-written destination prefixes are not rolled back by the retained
production contract. Actual production user bytes copied, privileged host calls,
guest executions and new Linux reference calls are all zero.

The earlier caller-only probe lost during an executor outage is excluded from
qualification. This publication contains the fresh complete production build,
host campaign and separate saved replay.

## Archive and saved replay

`evidence.tar.xz` is a complete new tar stream with 1448 payload files and one
embedded manifest. Every member name, mode, byte count and SHA256 was read back.
The payload contains all native/host reports, objects, original compiler outputs,
gates, linked libraries, whole root snapshots, journals, independent reviews,
all185 source inputs and the550 already bound compiler qualification files.
Host operating-system libraries and Python/binutils executables are not packed;
their exact identities and the matching trusted host requirement are recorded.

| File | Bytes | SHA256 |
|---|---:|---|
| evidence.tar.xz | 1671652 | eedb1e90f27a57a7ef46e7e40ede77d68e02a51aaf4ba5b9089104dfb95085e3 |
| manifest.json | 561737 | 8e6f1ef48b38711c86dbee3ca12fd54560fac35c1551cdceb6f1b53ebaa8260a |
| completion.json | 58011 | 52d5576f02d472de33f2672a2cd743917385a8ead7c81b5bb050873f64b6a1da |
| saved-readback.json | 1328 | 1fc1a6b54ae3ca4d236c8815a3bfb0ef048206173c972e4a1255da4076c40aeb |

The uncompressed tar is 57815040 bytes with
SHA2566ed66d05f1bec1517c62058e04abb76948ac149a8b6092d44c3eedfa14889bf9. The separately retained native checkpoint remains
unchanged and is referenced by the archive receipt.

Absolute paths are part of the saved identities. Restore the recorded paths in
a separate matching trusted Linux x86-64 environment; portable path rewriting is
not qualified. After restoration, the no-new-subject-call replay command is:

```sh
python3 tests/test_task_getrusage_owned_frame.py --verify-only /dev/shm/heptakernel-owned-frame-2d97/host-r1/report.json
```

Fresh rebuild uses `tests/task_getrusage_owned_frame_build_support.py` with the five
recorded compiler locations. A fresh host run uses its completed production
report and a new empty output directory; it adds new native subject entries and
must be counted separately.

## Frozen new source files

| Path | Bytes | SHA256 |
|---|---:|---|
| tools/author_task_getrusage_owned_frame.py | 14385 | a970c2bb9f5d9c5f80670fa2053863bdc5062b1b23bed23aef7f8820a8f468cc |
| src/task_getrusage_owned_frame.hepta | 31472 | 49057fd3f685fc028642680f99f082859b7fb8f26ac75e027aa52d59386e0ab7 |
| compatibility/task-getrusage-owned-frame-abi.json | 9152 | 8f78bbfef78fc1d3c1dd72142c955fe94e9aaab174ebaf2b48131f2fb92687ea |
| docs/native-task-getrusage-owned-frame.md | 6516 | 41e1774fce71ca38438d94ba2607a846e0f969f28dd9948ce765852fca6da9cb |
| tests/task_getrusage_owned_frame_build_support.py | 14163 | 517e5b604c892c25cfd35cc950c4adea65896b5fdac60751fa2b6adbf58e342c |
| tests/test_task_getrusage_owned_frame.py | 36442 | de69beb4f7043207c900f9b909820e08129ccc538f3cb6e93915b1a9ca083cf4 |
