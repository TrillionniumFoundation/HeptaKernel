# Owned-buffer sequential I/O checkpoint

This checkpoint qualifies the default HIA disk-init `read`/`write` route for
the declared initial process pages and bounded anonymous window. It retains
the previous 64 native objects and links 72 objects in total. Full Linux
acceptance remains **HOLD**.

The accepted ELF32 image is 2,147,032 bytes, SHA-256
`82173acc7bfe8bd100a07a8a98b02f5bcb54e63c2f9e70a44d6b25ee65cea36b`.
The image ends at `0x3e0000`, leaving 126,976 bytes before the DMA reservation.
The build binds 298 source inputs, both metadata contracts, all 165,721 added
native text bytes and thirteen added external-call relocations. Its build-only
receipt deliberately retains `runtime_qualified: false`; the separate guest
reports establish execution.

## Accepted execution

| Campaign | Boots or calls | Actual syscalls | Completed returns |
| --- | ---: | ---: | ---: |
| New owned-buffer path, PC/Q35 and two workloads | 4 boots | 116 | 116 |
| Existing ordinary runtime smoke | 1 boot | 66 | 66 |
| Existing complete process suite | 6 boots | 150 | 144 |
| Existing anonymous-memory runtime suite | 4 boots | 132 | 132 |
| Existing mprotect runtime suite | 4 boots | 140 | 140 |
| **Default-runtime total** | **19 boots** | **604** | **598** |

The six missing returns are expected process exits. All nineteen boots use
the same image. The new four-boot campaign observes 54 read/write syscalls,
28 positive owned-buffer transfers and 26,090 copied bytes. It includes six
full 4,096-byte transfers, six transfers across noncontiguous physical pages,
six short positive transfers and ten zero-prefix refusals. It compares full
returned registers, physical-page contents, canonical VFS state, private
request/plan roots, paging state, immutable runtime text and unchanged disks.
QMP never mutates guest memory or registers.

Separate terminal qualification has 64 actual guest entries: sixteen
successful unmodified cases, 46 expected unmodified refusals and two
deliberate observer-corruption controls. It uses 32 actual ordinary planner
entries and detects 496 offline observation corruptions, comparing 16,130,304
complete before/after root bytes. Second-segment refusal cases preserve the
complete first destination page.

The actual caller object also passes 117 host invocations with 200 instrumented
nonprivileged import calls, comparing 10,082,592 full-root bytes and 44,928
canary bytes. Those tests execute no privileged terminal or real VFS provider.
The tested caller object is byte-identical to the integrated object. The real
cache wrapper revalidates and reuses the same build twice with all ten compiler
arguments and no rebuild; this covers a preseeded revision, not first-cache
publication.

## Reproduce

Use the ten compiler profiles in [the build guide](../../docs/build.md#build-the-standalone-disk-init-runtime).
Build a fresh runtime, then invoke `make test-disk-init-usercopy-runtime` with
the pinned QEMU launcher and actual QEMU binary. The report identifies QEMU
10.0.13 and all exact tool hashes. The existing process, anonymous-memory and
mprotect targets reproduce the legacy suites. The host caller command is
documented in [its contract](../../docs/native-disk-init-usercopy-frame.md).
The separate [terminal contract](../../docs/native-disk-init-usercopy-transfer.md)
documents its finite hardware-state controls.

Source snapshots, emitted native objects, build reports, three reproduced
compiler profiles, guest inputs, complete memory captures, logs and earlier
attempts are included in the evidence capsule. Other locked toolchains can
be reproduced from the pinned source checkouts using the build guide.
Original absolute paths are retained as provenance; historical receipts are
not rewritten for a different machine.

## Evidence capsule

Concatenate the ten parts in lexical order:

```sh
cat evidence.tar.xz.part-* > evidence.tar.xz
sha256sum evidence.tar.xz
```

The result is 20,150,460 bytes and must hash to
`edf82039d6724b108c3a61cdd6cb36e87d52f68ba2b07919d1cb77ee82d4cc40`.
[archive-receipt.json](archive-receipt.json) also binds every part individually.
The archive contains `manifest.json` and regular `blobs/<sha256>` members.
The manifest maps 16,730 logical files to 4,168 unique blobs, preserving all
783,770,182 logical bytes without repeating identical contents. Every blob
and every declared length was read back and verified after compression.
There are no archive symlinks or path traversal entries.

The logical roots include `owned-usercopy-runtime-v2`, `guest-runtime`,
`terminal`, `legacy-regressions`, `publication-controls`, and `earlier-attempts`.
The separate terminal receipt retains the original gzip construction digest;
its complete contents are now published under the capsule's `terminal/` prefix.

The [publication report](report.json) distinguishes accepted counts, caller
controls and terminal controls. [cache-and-regression-receipt.json](cache-and-regression-receipt.json)
retains the independent regression and reuse receipt.

## Retained failures and limits

An executor restart erased the first tmpfs workspace. The caller and terminal
HIA source hashes were recovered exactly; the lost builds were rerun. The
first observer preflight found a live-module source-closure assertion defect
before QEMU. The corrected verifier checks deterministic added inputs while
retaining every old input readback, and v2 reproduced both v1 images exactly.
A later four-boot attempt ran out of disk while saving its final QMP snapshot;
it remains incomplete and receives no full-campaign credit. The fresh matrix
passed all four cases. A legacy setup attempt lacked e2fsprogs on PATH and
stopped before QEMU; the fixed wrapper overrides were used for all fifteen
accepted legacy boots.

The runtime remains one BSP with stable exclusive ownership and mappings,
IF/DF clear during transport, at most 4,096 bytes per call and up to two
segments. The transport uses aligned word accesses and preserves neighboring
byte values; it can touch surrounding bytes within an owned page. Positional
and pathname/metadata buffers retain their previous paths. No supervisor
page-fault recovery, general usercopy, SMP, process creation, or complete Linux
kernel compatibility is qualified by this checkpoint.
