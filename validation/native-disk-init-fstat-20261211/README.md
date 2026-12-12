# Native resident fstat: final retained evidence

The final standalone, frame-host, process-guest and runtime-regression campaigns
pass. All three integration campaigns bind the same final runtime report and
Multiboot image. This capsule qualifies **bounded private resident fstat**;
full Linux acceptance remains **HOLD**, and complete Linux `fstat`
qualification is not claimed.

## Results and their scope

| Campaign | Observed result |
| --- | --- |
| Standalone native HIA | 5,920 calls, including every size 0–4096, descriptor/OFD/inode provenance, aliases, cursor preservation, malformed state, high register bits and output boundaries |
| Actual host Linux ABI | 130 raw syscall observations on Linux 6.18.64; complete 144-byte layout checked against `os.fstat`, neighboring-byte and cursor preservation, and `EBADF` before `EFAULT` |
| Protected roots | 39 child-process guard-page calls, read-only request/state, and inaccessible unused inputs on early refusals |
| Native frame composition | 200 fstat cases alongside ordinary and process cases; 8,930,096 complete root bytes compared across the full host campaign |
| PC/Q35 process guests | 6 boots, 150 actual SYSCALL entries, 144 returns and 6 terminal exits; 54 fstat calls with 30 successful complete outputs and 4,320 stat bytes compared |
| Runtime regressions | 12 boots, 308 calls and returns, 4 successful programs, 2 native layout refusals, and other bootstrap/import refusals; these calls are separate regression evidence, not additional fstat coverage |

The two resident files report deterministic device/inode identity, regular-file
mode `0100600`, one link, root uid/gid, current size, a 4 KiB block size, eight
512-byte allocated blocks and zero timestamps. Those values describe the
private resident copies, independently of the original ext2 metadata. Fstat
leaves the entire 9,024-byte canonical graph and shared cursors unchanged and
writes only the admitted 144 output bytes. The raw Linux memfd observations
explicitly keep filesystem policy fields separate and do not constitute a
pinned-Linux boot qualification.

The 32-object VFS gate still contains 68 ABI records and 41 rel32 calls.
Fstat's body is local to the existing frame object. The runtime links 42 native
objects through separately bound graphs; no unified 42-object gate is claimed.
General process ownership, scheduling/SMP, faultable user copies, mounted
filesystem metadata, pathname stat/statx, live timestamps and permission
enforcement remain outside this qualification.

## Original reports

- [Standalone report](standalone-report.json)
- [Selected runtime build report](runtime-build-report.json)
- [Frame-host report](frame-host-report.json)
- [Process-guest report](process-guest-report.json)
- [Runtime-regression report](runtime-guest-report.json)
- [Compact source-bound summary](summary.json)

The build report's `BUILT` status records construction. The separate runtime
and process reports supply the corresponding `PASS` execution evidence. All
five report copies preserve their original bytes and absolute provenance paths.

The selected runtime revision is `20261212T030719Z-73c77a747aae`.
Its report SHA-256 is
`85e8fe00adc16f3bf25ce22b529097fb51e4ebb9aea32ba730df1b0d2bb2e425`.
The Multiboot image SHA-256 is
`7d9a1ea4456ef19d5436913ddf94c7243e4af3c7fdce2abc904288612f8ebec8`.

## Complete retained payload

| Archive prefix | Files | Original bytes |
| --- | ---: | ---: |
| `standalone/` | 45 | 3,063,669 |
| `runtime/` | 1,601 | 54,735,896 |
| `frame-host/` | 96 | 14,408,728 |
| `process-guest/` | 1,099 | 87,840,403 |
| `runtime-guest/` | 2,028 | 174,464,870 |

Additional members retain the four final logs, 203 source files frozen before
subsequent implementation resumed, the freeze record, exact compiler
executables and qualification reports, and the execution tool launchers.
The archive contains **5,098 files and 345,144,788 original bytes**, including
every source snapshot, native object/image, trace, real disk, expected byte
image and guest memory dump from the selected cohorts. All 4,691 entries in
the original artifact manifests are checked. Files omitted by those manifests'
basename filters, including nested reports, are also retained.

The compressed archive has **22,616,076 bytes in eleven ordered parts**:

| Part | Bytes | SHA-256 |
| --- | ---: | --- |
| [part 000](evidence.tar.xz.part-000) | 2,097,152 | `a80fa0def264b552f3805674276dd1a576d73ad9843e0e6a35dabbfff682d938` |
| [part 001](evidence.tar.xz.part-001) | 2,097,152 | `1b8872540c821b02a669ce5028fa29ce0308b5fa86d5d16c953a8e5fa6ac9612` |
| [part 002](evidence.tar.xz.part-002) | 2,097,152 | `00602e4905c0409f010d743157cfd61c7a01c40f38ed1b713a4a02a41d3a9387` |
| [part 003](evidence.tar.xz.part-003) | 2,097,152 | `375ff8eb09a7b241b6f917e05933a06df0a1a63c08fdb939e84a7d227db70473` |
| [part 004](evidence.tar.xz.part-004) | 2,097,152 | `bed2238d2ca390be39871a31fea11d2f91797e63f03a14c15e7b3f6a4a17241e` |
| [part 005](evidence.tar.xz.part-005) | 2,097,152 | `1fbb82fe1927dfacf45e43487a529379110c6c36432de14d954e49d6129cfaa6` |
| [part 006](evidence.tar.xz.part-006) | 2,097,152 | `49ca4200fd9f253bfa2c5214311b01c20feaba801e6798f046d116d0c94cb302` |
| [part 007](evidence.tar.xz.part-007) | 2,097,152 | `799c5c52f68ec7386ae69bcdb46005a5bb3f617181bcbbd82954dd84d313093c` |
| [part 008](evidence.tar.xz.part-008) | 2,097,152 | `f7112356dd6122ab699a6fb92c197a06fa38cbaceef9ffac3a22e289223d9364` |
| [part 009](evidence.tar.xz.part-009) | 2,097,152 | `619765032bc7f0ab3141068d2af58386e8040ac806b0bc64ad184dc368877301` |
| [part 010](evidence.tar.xz.part-010) | 1,644,556 | `68334a9ab22baeea36d0faaa5a0806f828dc91804eeb61abb7799f901f0aa59d` |

Each full part is 2 MiB; the final part is shorter. The original compressed
bytes were re-split without recompression. The combined archive SHA-256 is
`933c13362d40de55fa9910230693a703402a7d6766f186c6bfdb206923337aa4`.
[package.json](package.json) lists ordering, offsets, sizes, SHA-256 hashes and
Git blob identities. [artifact-index.json](artifact-index.json) records every
relative member path, size, mode and SHA-256. Original content bytes and modes
are preserved; tar ownership and timestamps are normalized. The complete host
execution environment is not bundled; 19 recorded executable identities are
checked again at retention.

Run the verifier from the repository root:

```sh
python3 -B validation/native-disk-init-fstat-20261211/verify_evidence.py
```

It reads the parts in their recorded order, verifies compressed bytes and xz
checksums, and checks each member's relative path, mode, length and complete
SHA-256 without extracting or executing archive members. The retained
[readback.json](readback.json) also records the final reread of all original
artifact inputs and frozen source copies after compression.
[retain_evidence.py](retain_evidence.py) preserves the packaging procedure;
the published capsule can be verified without the original run directories.

## Provenance and reproduction

[commands.json](commands.json) preserves the exact top-level invocations and
indexes 912 distinct recorded subcommand records with original artifact names
and JSON-pointer locations. Guest execution used the recorded QEMU launcher
and separately identified QEMU binary. The executing parent confirmed that
the local tool directory was prepended to PATH; neither `--smoke` nor
`--readonly-media` was used. Subcommand reports preserve the actual absolute
executable paths, stdout/stderr and command outcomes. The inherited PATH
suffix was not separately recorded.

[source-binding.json](source-binding.json) checks all 199 distinct reported
source inputs against the retained snapshots and the verified source freeze.
The four supplemental guide/make-target files bring the frozen-source total
to 203. Later paging edits are excluded from this capsule.
[runtime-selection.json](runtime-selection.json) maps relative archive
prefixes to the original directories and identifies the selected cache
revision independently of later changes to `current`.

Older runtime revisions, the first development fstat observation attempt and
other development runs are excluded and contribute zero formal results. The
final build log's reference to an obsolete revision is historical context,
not an additional accepted run. The capsule label follows the requested
20261211 session date; original UTC timestamps remain in retained records.
