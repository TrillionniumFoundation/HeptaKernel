# Native VFS raw-SYSCALL composition receipt

Local execution is **PASS** for the bounded contract in
[`docs/native-vfs-syscall-capture.md`](../../docs/native-vfs-syscall-capture.md).
Full Linux acceptance remains **HOLD**. This directory does not claim a
completed remote CI run.

- 130 actual PC/Q35 guest runs: 124 existing-profile runs and six new
  composition-control runs.
- 2,582 native raw captures and 2,580 native returns in the existing profiles.
  The seek overflow control on each board deliberately rejects before its
  last return. The new adapter controls add four separately recorded calls;
  the descriptor controls stop before user entry.
- 759 independent native frame cases, 1,518 protected-page calls and five
  separately compiled HIA controls. The Make rerun repeats this scope.
- 128 final guest input files were frozen and reread. Every executing native
  text section is bound to the ELF64 and the actually executed Multiboot image.
- All six legacy configurations have identical normalized preprocessed source
  with the new feature disabled. This source comparison adds no guest-run credit.

`summary.json` identifies the exact reports and archive. The compressed guest
report includes every observed frame and process record, all six independent
host Linux comparisons and the original policy exclusions. The older host's
three truncating-open error-order differences remain differences, not matches.
`native-frame-report.json.gz` retains the independent host/memory/mutant result.

`originals.tar.xz` contains **1,788 files**, including its internal artifact
manifest. It retains the final images, objects, raw frame streams, serial logs,
QEMU traces, process results, native host originals, source snapshots and exact
compiler qualification artifacts. All archived entries were opened and their
lengths/SHA-256 values verified after writing. `artifact-manifest.json.gz` is
the same file index, without needing to unpack the archive.

The archive SHA-256 is
`9391118abe0d85dafaff07c457a15687898735939a6276311918b0df2e3b5697`.
The uncompressed final guest report SHA-256 is
`60f06ccaa56f46c96fdf23780cdd76cad04d7abe927d1cf6ad13a16ed56f1dae`.

The `development/` archive subtree and separate failed report preserve an
earlier rejected campaign: the seek builder omitted the inherited positional-I/O
flag, and the actual pread returned `-ENOSYS` at call 16. The original pre-fix
Python harness bytes were not retained; this development campaign has no PASS
credit. The final builder supplies the complete inherited profile chain.

The archive's `integration/` files (top-level Makefile, CI recipe and contract
document) were read after final execution and are identified separately in the
summary. They are not retroactively presented as frozen runtime inputs.

The exact executed final Make entry and compiler/emulator paths are retained
in `originals/build/native-vfs-capture-final.log`. Reproduce using fresh output
directories and the public Make targets documented in the contract.
