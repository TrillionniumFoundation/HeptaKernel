# Owned-page positional I/O native checkpoint

This checkpoint adds bounded `pread64` and `pwrite64` to the default owned-page
frame. The new image is built and independently reverified. This receipt records
host execution and prepared guest inputs; it does **not** claim a QEMU boot of
the new image. Full Linux acceptance remains HOLD.

The [machine-readable receipt](report.json) distinguishes these observations:

| Campaign | Observed result |
| --- | --- |
| Default image | 76 native objects; SHA-256 `427b45a6720332737f4f7009b9df5e5666c9b2170defcaf8bdad697879cdfeaa` |
| Ordinary provider gate24 | 13 objects, 22 ABI records, 9 relocations |
| Instrumented native caller | 297 calls, 555 imports, 25,594,272 compared root bytes |
| Real ordinary HIA providers | 9,762 calls, 129,334,438 compared root bytes |
| Separate Linux host reference | 23 raw calls, 188,416 compared user-buffer bytes, 46 cursor observations |
| Disk programs prepared | Four PC/Q35 workloads, 150 planned returns; no guest execution in this receipt |

The original 64-object base and all ten compiler identities are retained. Three
shared providers are admitted only after complete object-byte equality. Twelve
added objects and twenty-two added external calls are bound in both ELF
encodings. The image ends at `0x3f0000`, leaving 61,440 bytes before the unchanged
DMA reservation at `0x3ff000`.

The [contract](../../docs/native-disk-init-owned-pio.md) explains original-count
admission, full-width offsets, partial copies, sparse publication, append
behavior and unchanged shared cursors. The source-bound build still reports
`BUILT` with `runtime_qualified: false`.

The remote runtime workflow builds all ten locked compiler profiles and runs
`test-disk-init-owned-pio-runtime` beside existing read/write, fstat, memory,
process and permission-fault campaigns. It also executes the independent
ordinary provider controls. A queued workflow is not a passing result.

The failed source-recovery and compiler attempts are retained separately from
the successful native build. Their causes were missing restored baseline
inputs, an extra restored newline, and a generated function/entry parameter
name mismatch. No source validator, compiler lock, object gate or layout bound
was weakened to obtain the successful build.

## Retained native evidence

The five `native-evidence.tar.xz.part-*` files concatenate in filename order to
`native-evidence.tar.xz`. The [archive receipt](archive-receipt.json) binds every
part and the complete archive. Its 10,007 regular files were read back against
the complete manifest after compression. The archive retains original native
objects, source snapshots, full state-comparison traces, reports and failed
attempts. It contains no guest execution of the new image.

The compiler artifact reference in the receipt records where the ten unchanged
compiler directories were obtained. They can also be rebuilt from the pinned
source locks using the [build guide](../../docs/build.md). Absolute paths inside
raw reports are original provenance paths, not claims of relocation-independent
execution.
