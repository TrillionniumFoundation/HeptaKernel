# Native linux_dirent64 batch: persistent r3 evidence

This package records a new resident HIA record-emission component. It does not
claim a complete getdents64 syscall, a selected default kernel owner, any guest
boot, or full Linux acceptance. See [the ABI and semantics](../../docs/native-linux-dirent64-batch.md).

| Actual execution | Fresh campaign | Independent saved replay |
| --- | ---: | ---: |
| Subject HIA calls | 1,553 | 1,553 |
| Source-compiled wrong-implementation calls | 3 | 3 |
| Native prelink gate calls | 4 | 4 |
| Subject / control / gate compiler invocations | 2 / 6 / 1 | 0 / 0 / 0 |
| Host Linux getdents64 calls | 203 | 0 |
| Guest executions | 0 | 0 |

The fresh subject calls comprise 1,351 model cases and 202 actual Linux-output
comparisons. The maximum valid 64-by-4095-name call emitted 263,680 bytes.
Three independently compiled mutants were rejected by the whole-buffer oracle.
The separate record suite passed all six tests: two real HIA compiler
processes (one success, one intentionally rejected input), one real timed-out
Python child, and explicitly labeled simulated/missing-record controls.

## Exact reports

The actual new reports remain inside the archive at:

- `runs/native/report.json`: 547,087 bytes, SHA-256
  `c2f3b1d2d57cfde8764c76ea2c49e00c977ebd8ff6ce5104d1c5aed582c36a36`.
- `runs/saved/report.json`: 7,119 bytes, SHA-256
  `092385db3e1e4e3af3400b6756f02a499f3eb94bd542db8000728bef600d40fe`.
- `runs/records/report.json`: 24,099 bytes, SHA-256
  `af255f5f9c4811a3d955eb137b43e91a114a9bcf666fff6b59a6e789cf2fcb2b`.

The 13,080-byte subject object has SHA-256
`71ee16b7fb2069961eaf4cf29da1bc820c2ee99b5353e98da9b6d782d92c9648`.
Its complete 11,973-byte text is checked against both linked and loaded memory.

## Archive and recovery

`raw-evidence.tar.xz` is **2,846,212 bytes**, SHA-256
`34160de9a4faaad1c36c7f9d5e345751f88ba4741ac0636778b4ce3dd38dde0b`.
The readback checks all **269 members**, including the embedded manifest,
with **268 payload files / 18,759,002 payload bytes**. Every file's bytes,
size, mode and membership was checked against the originals after packing.

The archive includes exact source/locks/Linux references, all command/status
and stdout/stderr files, two raw native case journals, the real Linux journal,
original subject/control objects, shared libraries, guarded gate buffers,
original Core/Views loader inputs, and restoration/launch scripts. It carries
both complete journals rather than substituting a summary for saved replay.

Archive paths are relative to this original canonical base:

`/workspace/scratch/6caa50edc224/linux-dirent64-native-r3`

Recorded paths are absolute and were not rewritten. Saved verification on a
restored environment requires that same canonical path, exact recorded host
Python/ld/nm identities, and compatible system libraries. The host runtime is
not distributed in this archive. Restore into an isolated environment with
no conflicting paths, or use the documented fresh-campaign CLI to generate
new evidence with qualified tools. Reusing the original compiler inputs does
not constitute a new bootstrap run or qualification of all 13 profiles.

The component references locked Linux v7.3.10 source but the actual comparison
host ran Linux 6.18.64. The independent parent-owned Linux reference package
is separate; its 60 calls are not included here. Earlier transient cohorts
lost their raw native evidence after a reset. The lost-cohort notice preserves
that distinction and does not reconstruct old reports or promote observations
into this r3 result.

`summary.json`, `manifest.json`, and `readback.json` are the small review
entry points. Production source, original receipts, native objects and raw
run evidence were unchanged during packaging.
