# Original-compiler and readonly ordinary-ABI evidence

The fixed HIA source is 39,987 bytes, SHA256
`8064e3efc1d668106598bea557636e28fc79c2b645195945a4a4805366041c6b`,
already retained by source recovery ab73452b2ea922840167e348075f9277bff19800.

Two actual invocations of the original selected disjoint compiler
`f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07`
each returned zero with empty stderr. Complete original stdin and binary stdout
are retained. Both outputs are identical: **34,504 bytes**, SHA256
`d268247326f3e139cb29ea7178a2b4ac600ef42c5c4139c0f546689829150866`.
The only allowed process target in the driver was this original compiler.

The independent readonly inspector extracted only the complete original pure
`elf` and `abi_records` definitions from two pinned source files. It did not
import their containing modules or any foreign transport. It accepted exactly
five ordinary ABI records: the six-word public export and four six-word imports.
The PMM result remains u32; the export and remaining providers return u64. All
1,632 ABI metadata bytes, symbol bindings, four external rel32 call sites,
addends, opcodes and zero placeholders were checked. Four complete changed-object
inputs (export result width, PMM result width, rel32 addend, placeholder) were
read as data and rejected. No object was executed.

The capsule has **32 files / 444534 uncompressed
bytes**. It contains all newly consumed source/reader bytes, complete compile
streams and commands, both identical objects, original and changed ABI-reader
inputs, all reader streams, and exact drivers. All files were restored into a
fresh directory and read back byte-for-byte and mode-for-mode.

The original 853,923-byte compiler executable is referenced by its exact
identity and immutable original capsule
`daa8571e5ba70ca364e7f53d357fcb9f7952687c`, directory
`validation/exec-joint-path-admit-static-v1-20261231/build-v2/`.
It is the one intentionally excluded duplicate; this small capsule does not
claim to embed the whole original toolchain or repository.

- Archive: `complete-compiler-abi.tar.xz`, 26112 bytes,
  SHA256 `b3aacf8d2b230b33c96f7af7c47c057c5990adeba17a7a0aeb590dba451a4496`.
- `index.json`: complete file paths, byte counts, hashes, modes, exact compiler
  identity, and unmodified original compile/ABI reports.
- `complete-readback.json`: actual full restoration result for every file.
- `restore_compile_abi.py`: bounded single-XZ validation and complete indexed
  restoration. Use `--archive`, `--index`, `--output` (fresh directory), and
  `--report`.
- Top-level original report/driver copies allow direct review without extraction.

This increment executed **two original compiler processes, zero generated
subjects, zero HIA functional interpretations and zero guests**. It did not link
the complete provider graph or establish a combined stack bound. Runtime and
default adoption remain false. The earlier interrupted pending 35-case suite
remains UNKNOWN and was not restarted.
