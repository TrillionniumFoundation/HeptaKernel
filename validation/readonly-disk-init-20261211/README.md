# Read-only disk-init integration: recovered runtime evidence

The ten-boot read-only runtime campaign was repeated successfully from a clean,
detached source projection of commit
`7c37bd9b6fd4bd5b403907b2ccc7ab1b30d4987d`. The resulting kernel image has SHA-256
`5fa2b3a3c9471faf64b0b84aff003b90f45b01a8710de74259b1e7ac7516cd0c`, exactly matching
the previously published common runtime build and writable-media campaign.

`rerun-originals.tar.xz` retains the complete new runtime campaign, including its
report, 1,704 manifest-bound artifacts, generated disk inputs, raw guest memory,
register traces, QEMU commands and output. It also includes selected rebuild
proofs: the build report, linked executable, bootable image, boot observer object
and linker script. The archive contains 1,721 files, is 3,835,352 bytes long, and
has SHA-256
`1e930546c1b582291670d242bbd81fb0937ec6ad57cebb0dfb17b88cd114ce27`.
Every archived file was reread and checked against
`rerun-artifact-manifest.json` after compression.

The complete native compiler outputs and source-build graph are already retained
in [`../native-vfs-frame-bridge-20261211/originals.tar.xz`](../native-vfs-frame-bridge-20261211/originals.tar.xz).
They are referenced instead of duplicated in this runtime archive. This archive
alone does not contain the entire native rebuild graph. Original absolute paths
in the runtime report map to the archive's `runtime/` prefix; selected new build
files are under `selected-rebuild/`.

## Repeated observations

The same image completed all ten read-only boots: four independent successful
program executions on PC/Q35 and 1/4 KiB ext2 images, four diagnosed missing-file
or invalid-ELF cases, and two memory-admission refusals. The successful programs
made 308 actual syscalls and completed 308 returns to CPL3. Eight admitted boots
completed 8,192 native sector reads each, for 65,536 reads total. Every complete
4 MiB guest snapshot matched its independently generated disk. All ten complete
backing disks remained unchanged.

Both QEMU file and raw block nodes explicitly selected read-only access and
disabled automatic access fallback. Raw context dumps for all eight admitted
boots contain `VBLK0003`, an offered RO bit and negotiated feature value 32.
`rerun-independent-review.json` records these checks and verifies all 182 source
inputs by content SHA-256 and by their Git blob identities in the frozen commit.
The recovery was isolated from subsequent lifecycle and CI source edits.

## Earlier interrupted archive

The first campaign also included six standalone snapshot executions and 32,802
native reads. Its combined 21 MiB archive was lost when the executor disconnected
before upload. That earlier record is preserved in
`prior-interrupted-retention.json`. The six standalone snapshot executions were
not repeated as part of this recovery; their original raw evidence is still
unavailable. The fresh ten-boot runtime evidence above is retained in full.

`summary.json` distinguishes these retention states. Local execution does not
establish a successful remote CI run. Whole-Linux acceptance remains `HOLD`.
See [`../../docs/readonly-disk-init.md`](../../docs/readonly-disk-init.md) for the
implementation boundary and reproduction commands.
