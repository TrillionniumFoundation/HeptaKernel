# Parent-owned Linux reference file lifetime

This capsule qualifies a reference-harness repair. No HIA implementation or
syscall expectation changed. Full Linux acceptance remains **HOLD**.

The previous private paths used `/proc/self/fd/<keeper>`, with inherited
read-only descriptors numbered 64 and above. The close-range guest closes
descriptors 8 through `UINT_MAX` at phase 40, then reopens `beta` at phase 61.
That child had already closed the descriptors its paths needed.

The helper now captures the parent PID before fork and uses
`/proc/<owner-pid>/fd/<keeper>`. Independent read-only parent descriptions stay
alive until child completion and final content checks. Every writable backing
description closes before the helper yields. Fork initially copies the keeper
descriptors; CLOEXEC removes the child copies on successful exec. Child table
changes cannot remove the parent's anchors. Actual shmem backing and the
existing device/inode, access-mode and content checks remain mandatory.

## Focused result

`tests/test_linux_exec_reference.py` executes the identical ordinary C ELF in
two cases: inherited keepers closed by exec, and the entire child table closed
before exec. Both observe `ETXTBSY` while a writable executable description is
open, close it, then successfully exec. The program confirms absent keepers,
closes its entire table, reopens `beta`, shares a cursor through `dup`, writes
two bytes, closes the table again and reopens the same file.

| Observation | Result |
| --- | --- |
| Successful identical-ELF executions | 2 |
| Complete table closes before / after exec | 1 / 4 |
| Final beta bytes | `UVWXok` |
| Original alpha and parent inode identities | Unchanged |
| Parent descriptor cleanup and source reread | Passed |

Reproduce with `python3 -I -S -B tests/test_linux_exec_reference.py --output
build/linux-exec-reference-lifetime` (one shell line). The dedicated Linux
reference file lifetime workflow runs the same command. The C program is a
host test, not target implementation; this does not replace larger guests.

## Separate discrepancy remains open

The existing [failed replacement run](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/48700492710)
has correct memfd backing and a completed 37-call prefix, followed by SIGILL.
Its already-recorded host result disagrees with a fixed address/offset assertion
in the unchanged ELF. The first failed instruction was not captured. Advertised
LA57 capability alone does not prove the active paging mode. This read-only
evidence remains open separately; no new address discovery was performed and
no comparison expectation was relaxed.

The parent commit's [native coordinator run](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/48700492826)
passed every step. Its retained API receipt does not imply all workflows passed.

`summary.json` records scope and counts; `artifact-manifest.json` hashes all
15 members of `originals.tar.xz`. The archive retains the focused C source/ELF,
child observations/report, exact relevant extracted prior CI artifacts and
read-only review, observed coordinator CI state, and the three changed source
and workflow files. The original 21 MB CI ZIP is not duplicated. Earlier
evidence directories remain unchanged.
