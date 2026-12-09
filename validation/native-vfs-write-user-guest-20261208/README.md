# Native direct-write actual-exec evidence

The first complete six-process PC/Q35 campaign passed. Production returns all
expected values, including six write calls per guest while their actual input
page is absent. Separate native eager-load and errno-extension controls are
precisely detected. Full Linux acceptance remains **HOLD**.

See [the component contract](../../docs/native-vfs-write-user-guest.md).

- `receipt.json` records the observed results, exact source snapshot, archive
  hashes and limits. The source snapshot is authoritative: it includes the
  concurrently developed direct native entry and its existing owner.
- `report.json.gz` preserves the exact final report bytes.
- `complete-evidence-manifest.json.gz` records every archive member's path,
  length, SHA-256 and mode.
- `complete-evidence.tar.xz` includes the full execution output and copied
  workspace under `execution/`, the outer console output under `execution.log`,
  and pristine guest/nested-builder source inputs under `inputs/`.
- `verify-evidence.py` independently checks the archive, every member and mode,
  and the compressed report against the recorded hashes without executing any
  archived code. Run it with `python3 -I -S -B`.

All archived bytes and modes were reread and checked, then original files were
reread unchanged. Absolute paths in original reports identify the actual run;
archive paths supply their retained counterparts. To reproduce from the
archive, copy the execution workspace into a fresh source directory and overlay
`inputs/` to restore pristine fixture sources before running the test with
separately qualified compilers, QEMU and a new output directory.

The same 3518-byte ELF executes successfully on Linux 6.18.64. This reference
checks identical syscall results; only the QEMU observer injects temporary PTE
removal. General faultable user copying remains unimplemented.
