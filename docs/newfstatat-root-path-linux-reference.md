# Bounded Linux all-slash root newfstatat reference

Date: 2026-12-21.

This is an opt-in **Linux-host functional reference**, not HIA execution.
The implementation is in
[the root-path runner](../tests/test_newfstatat_root_path_linux_reference.py);
its 32 offline contracts are in
[the separate contract suite](../tests/test_newfstatat_root_path_linux_reference_contract.py).
The default entry and CI workflow run only offline mocked contracts.

## Explicit execution

```sh
python3 -I -S -B tests/test_newfstatat_root_path_linux_reference.py
python3 -I -S -B tests/test_newfstatat_root_path_linux_reference.py --live-reference
```

The live command starts exactly one isolated, time-bounded worker. Only Linux,
x86-64, little-endian LP64 and the verified 144-byte stat layout are admitted.
Every pathname and output address belongs to a retained process buffer.
There is no caller-supplied pointer, arbitrary path, implicit retry or report
file option. A live envelope is emitted on stdout; its successful return is
validated against the complete bounded plan and independent root metadata.

## Observed matrix

| Input family | Explicit calls | Expected outcomes |
| --- | ---: | --- |
| Every slash length 1..63 across three dirfd roles | 189 | Success |
| Seven additional accepted flag combinations across the same roles | 21 | Success |
| High-word syscall, dirfd, flags and combined forms | 12 | Success |
| Three invalid low flag forms, with and without high words | 18 | EINVAL |
| Total | 240 | 222 successes; 18 expected errors |

The three descriptor roles are AT_FDCWD, -1 and an opened regular file.
Absolute root lookup ignores all three. A separately opened root descriptor
supplies the 13-field expected metadata through os.fstat. It is not derived
from any newfstatat output. Two setup os.fstat calls and one final root recheck
are counted separately. Full 64-bit arguments are marshalled before the
kernel applies the syscall's own low-word interpretation where appropriate.

The parent-retained execution runs on **Linux 6.18.64**, x86-64 LP64, using
Python 3.12.16. All 240 requests complete; no case fails or remains unrun.
Source identities are unchanged, the root baseline is unchanged and the
owned temporary fixture is removed. The observed root inode is 2; the HIA
resident namespace deliberately uses its separately authored inode 3.

## Retained identities and scope

| Record | Bytes | SHA-256 |
| --- | ---: | --- |
| Canonical successful report | 284,173 | `00bd633abd90218e939bb420ce01fde7eea58e8d2ae370fb7118d542d5d71c5c` |
| Persisted complete envelope | 388,627 | `7177cf54766a270dfb439afdc70c8421c4f93548a53caa19709562cb71ac32f7` |
| Authored input plan | 123,248 | `d30410dc50553abe3ecc10e4d3fdb97db5e0fc28a56c9bba57da9f33575496a5` |
| Runner | 23,655 | `cc7de82b3d1ba8dc1360d62a22939b1a59bcb0b31c7e6362df1a3c334a160053` |

[The complete observed report](../validation/native-vfs-newfstatat-root-path-20261221/linux-root-path-reference.json)
is retained alongside
[the source-bound HIA checkpoint](../validation/native-vfs-newfstatat-root-path-20261221/checkpoint.json).

The 240 count covers explicit libc.syscall attempts and completed reference
returns, not every process syscall or independently traced kernel dispatch.
The worker performs zero HIA model/native calls, zero HIA guest calls, zero
boots and zero compiler invocations. Linux 6.18.64 is not the pinned Linux
7.3.4 baseline. Matching this bounded host behavior does not qualify the
integrated runtime, general directory traversal or whole-Linux compatibility.

## Offline and interpreter compatibility

The workflow runs all 18 offline suites, totaling 466 tests. The root reference
adds 32 contracts for plan bounds, signed/full-width marshalling, metadata
comparison, source/fixture lifecycle, host admission, deadlines, result counts,
worker envelopes, malformed reports and explicit opt-in.

An independently discovered Python 3.14 mock_open/ExitStack incompatibility
in the existing empty-path report tests is repaired with a concrete
context-manager stub. Those 33 tests pass on Python 3.12, 3.13 and 3.14.4.
No production reference code or HIA source changes for that repair. The failed
fresh-runtime attempt remains recorded and must be followed by a separately
frozen build; local offline success is not a GitHub Actions result.
