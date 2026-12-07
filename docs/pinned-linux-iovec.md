# Actual pinned Linux 7.3.4 vectored-I/O reference

The fixed Linux reference passes all **82 interoperable directed cases** from
the existing 95-case corpus and the **87-call mixed syscall prefix**, on both
PC and Q35. Each final VM exits 33 and produces 169 complete original records.
Every recorded return, full user page, complete file and live FD attribute
matches the independent candidate model. This is actual Linux 7.3.4 execution;
the earlier Linux 6.18.64 host observations remain separate, unchanged evidence.

This campaign uses **initramfs/ramfs regular files**. It does not claim memfd
or tmpfs equivalence: the reused reference image has CONFIG_SHMEM and
CONFIG_MEMFD_CREATE disabled, and the actual guest memfd_create probe returns
`-38` (ENOSYS). Its statfs result is RAMFS_MAGIC `0x858458f6`. The observed
regular-file cases match; broader filesystem equivalence is not established.
No HIA target or privilege profile changes are part of this reference.

## Independent input and execution

The source corpus is candidate commit
`6cae234277f3614f6ffb2d42eeffaf5c824d9734`, specifically
`tests/vfs_iovec_model.py`, `tests/test_vfs_iovec_native.py`,
`tests/guest_open_iov_scenario.py` and the original model inheritance chain.
The exporter preserves each directed case's original index, operation, FD
word, iovec pointer/count, initial file bytes, initial cursor, mode, append flag
and complete 4096-byte input page. It selects exactly the existing 82
`oracle=true` cases, with no outcome-based selection. All 13 exclusions and the
12 mixed bounded-capacity suffix indices are enumerated in the report.

Only raw inputs enter the initramfs. The independent static C `/init` receives
no expected return, expected after-page, expected after-file or native owner
output. Expected model data stays in a separate host-side archive. The C
program runs real Linux readv/writev and, for the mixed sequence, actual openat,
dup and lseek calls. Original returned FD numbers remain in the capture; a
separate logical-FD field maps the real open/dup results to the eight-slot
scenario namespace. The checker independently verifies that allocation map.

The guest creates a private anonymous mapping at `0x5ff000` and applies actual
PROT_NONE to its first and third pages, leaving the captured page at `0x600000`.
The original out-of-window mixed pointer `0x700000` is translated to the real
PROT_NONE trailing page at `0x601000`, exactly as in the existing host sequence.
The public syscall receives the original 64-bit count and FD argument words;
Linux performs its own ABI truncation and import checks.

After each operation, the guest copies the actual whole user page and reads
each actual file through a separate observer descriptor, including an EOF
check beyond the retained data. It queries every live descriptor's cursor,
F_GETFD and F_GETFL, preserving shared-OFD observations without moving those
cursors. Original seeding-write and initial-seek returns are retained for each
directed case. None of these snapshots is filled from model expectations.

Each binary observation is 12,672 bytes: original ABI/result metadata, eight
FD-state rows, the full 4096-byte user page and two 4096-byte file slots with
explicit actual lengths. A versioned header, terminal marker and record count
reject incomplete streams. The C program reports COMPLETE when it has executed
all inputs; only the independent host comparison can declare PASS. Its
ordinary-host guard exits 78 before changing files, mappings or permissions.

## Results and ordering evidence

| Final run | Directed | Mixed prefix | Full matching records | QEMU exit |
| --- | --- | --- | --- | --- |
| PC | 82 / 82 | 87 / 87 | 169 / 169 | 33 |
| Q35 | 82 / 82 | 87 / 87 | 169 / 169 | 33 |

An initial two-board run also passes. The final run adds a complete hash list
of every project module actually imported by the models and six independent
checks of retained-record integrity. Those checks alter copies of original
observations after execution: raw result, cursor, user-page byte, file byte,
FD_CLOEXEC flag and missing footer. Every altered copy is rejected; original
streams remain unchanged. No altered data is supplied to a running guest.

Selected original results are identical on both final boards:

| Case | Actual result | Observed implication |
| --- | --- | --- |
| readv/writev negative later length | -22 | Later negative length wins over an earlier bad data address; data range checking follows full import. |
| readv/writev negative before later table fault | -22 | A completed earlier negative-length entry wins over an inaccessible later entry. |
| readv/writev missing base word with negative length | -14 | The base-word access fault wins before that entry's signed-length rejection. |
| readv/writev high 32 bits in count | 2 | The low unsigned 32-bit count controls import. |
| readv/writev high-only count | 0 | Truncation to zero does not access the invalid table pointer. |
| readv single huge length | 6 | Single-vector length is clamped before range validation; the six-byte file is read. |
| readv/writev multiple-vector huge range | -14 | The original multi-vector range is rejected before total clamping. |
| readv/writev later-vector fault | 3 | A positive prefix is returned and cursor becomes 3. |
| readv/writev fault within first vector | 2 | The accessible two-byte prefix is preserved. |
| readv/writev partial after empty vector | 1 | Zero-length entries do not discard the reachable one-byte prefix. |
| readv EOF before inaccessible data | 0 | Valid import can reach EOF without touching inaccessible data. |
| readv EOF with invalid imported address | -14 | EOF does not bypass import validation. |
| bad FD or wrong mode before invalid count/pointer | -9 | FD and mode admission retain priority. |
| full total before append | -22 | Original cursor plus full imported total is checked before append selects inode EOF. |

The mixed run additionally checks two independent opens of the same inode,
dup-shared cursor movement, writes visible through the other open, pointer and
data aliasing, a read overwriting a later iovec-table entry, append prefix
behavior, EOF, mode/CLOEXEC state and large-cursor overflow. All live cursors and
both complete files are compared after every one of its 87 calls.

The exact 13 directed exclusions remain the corpus's pre-existing bounded
write cases, including the single huge write and writes at profile capacity or
giant positions. The last 12 mixed operations are the finite-capacity suffix.
The reference does not silently reinterpret these profile limits as Linux
filesystem limits and does not claim all 95 directed or all 99 mixed calls were
executed. Full Linux acceptance remains HOLD.

## Locked reference and reproduction

Linux commit: `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d` (7.3.4), tree
`d07c331ebf5acbde9ebf9caea9eac6e33b07ad77`.

The existing separately built network reference image is reused unchanged:

- bzImage SHA-256: `501c81eb614860681bf8156a5aa01ac35390434628c3e2a2548ade9682c4a77b`.
- Expanded config SHA-256: `97bb8e60bea3927ac244bf833ecf8b9d7fbf99f2c9710d8ba49804c1e17f7449`.
- Actual QEMU executable SHA-256: `d3c1a558ad220e77a4412048c8d96b44f8c2b41c7ad2a4ecfe522a4b122fe067`.

All raw syscall numbers are checked against the exact pinned
`arch/x86/entry/syscalls/syscall_64.tbl` object, which is retained in the original
archive. The source-order binding retains six exact pinned Git objects, function hashes
and checked FD/mode/import/field/range/clamp ordering. The kernel source
contract is documented separately in
[vfs-iovec-source-order.md](vfs-iovec-source-order.md).

```sh
python3 -B tests/test_pinned_linux_iovec.py \
  --linux-root /absolute/pinned-linux \
  --kernel-build /absolute/qualified-network-build \
  --qemu /absolute/qemu-launcher \
  --qemu-binary /absolute/qemu-system-x86_64 \
  --output /absolute/new-campaign-directory \
  --archive /absolute/persistent-checkpoint.tar.xz
```

`--archive` is required. Success, mismatch and exception paths save the report,
all original output, exact source inputs and generated probe artifacts to the
archive in the same process before returning. Timeout is failure. Evidence is
under `validation/pinned-linux-iovec-20261207/`; no prior host-oracle result is
relabeled or overwritten.

## Independent main integration

A fresh main execution repeats the final two-board qualification, with 82
directed and 87 mixed full matching records per board and exit 33. All fifteen
frozen project inputs, input bytes and host-only expectation bytes are identical
to the qualified checkpoint. The independent review reads the complete new C
probe and Python exporter/checker and rehashes all six pinned source objects.
All twenty-one raw syscall numbers are bound to the pinned x86-64 table.

The new archive retains thirty original regular files, all rehashed by the
main receipt, plus a separate complete invocation/stdout/stderr archive.
Review adds no execution. Reused kernel/config identity, actual ramfs, ENOSYS
memfd and the thirteen/twelve pre-existing exclusions remain explicit.
See `main-integration.json` and `main-originals.tar.xz` in the validation folder.
