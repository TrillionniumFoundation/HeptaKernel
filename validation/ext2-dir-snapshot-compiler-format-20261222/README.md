# Ext2 directory snapshot: isolated compiler rejection and minimal repair

The complete preserved records are in `raw-evidence.tar.xz`. Its 87 members contain `diagnostic-r1/`, `diagnostic-r2/`, `diagnostic-r3/`, and a complete `manifest.json`; `readback.json` records the full byte, size and mode comparison. The detailed filenames below are relative to the archive's `diagnostic-r3/` directory unless a different diagnostic directory is named. This package contains no native functional-test results.

The locked Views compiler accepted the complete module after removing exactly four empty lines between `end` and the following `fn`. No nonempty source line, function signature, instruction, constant, branch, buffer operation, compiler binary, or lock was changed.

The original 21,862-byte source has SHA-256 `9e7894d92d67d9fe9c8e5423465a5bb3c9cff7ba22c151e9f3ac8f94fe7c0c69`. The repaired 21,858-byte source has SHA-256 `25572e22b489d3b1459099ff4496d39e84c308068a057f3c62c1b0f492f87566`. `source.patch` shows the four exact deletions.

## Actual diagnostic sequence

- `../diagnostic-r1`: four compiler processes. The exported three-view stub succeeds. Adding the second stub with an empty function separator fails. The existing Linux dirent64 module succeeds with the same compiler.
- `../diagnostic-r2`: six compiler processes. Renaming results or parameters does not repair the two-function case; a one-function alternative succeeds; removing only the empty separator makes the two-function case succeed.
- `diagnostic-r3`: four compiler processes. The original complete module fails with exit 2 and empty stdout/stderr. The repaired complete module succeeds twice with exit 0. Both produce exactly the same 17,440-byte ELF object, SHA-256 `de197909be52faa0d53ddf130885e1d0bb7dcdc41b18750a8519b3bc2a2e24a7`. Reinserting one empty separator makes the full module fail again with exit 2 and empty stdout/stderr.

Each case preserves the exact source, command and environment, exit record, raw stdout bytes and raw stderr bytes. The diagnostic drivers and actual tool responses are preserved separately. These records do not overwrite the earlier smoke or syntax-isolation failures.

`readelf.stdout.txt` is the actual successful read-only inspection of the compiled object: ELF64 little-endian x86-64 relocatable, one global function export `native_ext2_dir_snapshot`, a `.hia.abi` section, and no relocations. The two identical ELF outputs establish compile reproducibility for these two invocations only.

## Execution boundary

This batch ran 14 actual HIA compiler processes and one read-only `readelf` inspection. It executed **zero native module calls and zero guests**. It does not establish ext2 parsing correctness, complete failure-before-write behavior, kernel integration, or runtime promotion. Those functional checks remain separate.

The canonical HIA file was updated only after comparing its complete bytes with the saved original. `applied-fix.json` binds the original, replacement, compiled object, readelf streams and Python version. The recorded compiler identity is in each diagnostic report.
