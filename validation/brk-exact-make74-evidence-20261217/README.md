# Exact Git materialization, failed Make74 and tmp diagnostics75/76

This checkpoint preserves the requested original evidence for source commit
`5acb631c31252efc6cc7bcb46b34be48a49f307e`. It changes validation files only.
No HIA compiler, HIA native routine, HIA/Linux guest, Make or strace was rerun
to create this archive. Default syscall12 and full Linux acceptance remain open.

## Original outcomes

| Record | Preserved outcome |
|---|---|
| Exact Git materialization73 | Original input, materialized source manifest, omission manifest, command records and report retained |
| Make74 | Direct Make returned -11; stdout/stderr were empty; original summary remains FAILED |
| Diagnosis75 | Read-only tmp and strace cases returned139 through bwrap; original values remain unchanged |
| Diagnosis76 | Diagnostic report PASS: read-only tmp139, private writable tmp0, output-sync=none0, original strace139 |

The diagnosis75 outer assertion failure is not relabelled as success. Root
retains its original external job request/terminal separately. These files
preserve both the direct Make -11 value and the diagnostic wrapper139 value.

## Streaming analysis of the original76 trace

The original `original-strace.stderr` is 5,068,314 bytes and 54,108 lines.
Independent reads before, during and after analysis/archiving agree on SHA256:

`0dfbf6e3a8e3a5b78a819ce4f8a9b91dbc55d42921fd2350e83247ef46cc8b38`

| Item | Count |
|---|---:|
| Failed syscall lines with EROFS | 36,059 |
| Lines containing SIGSEGV | 2 |
| SIGSEGV text occurrences | 3 |
| SIGSEGV delivery events | 1 |
| SIGSEGV termination records | 1 |
| execve call entries | 1 |
| execveat call entries | 0 |

The sole execve starts `/usr/bin/make` with `--jobs=2 --output-sync=target`.
The first EROFS appears at line18:

~~~text
openat(AT_FDCWD, "/tmp", O_RDWR|O_EXCL|O_TMPFILE, 0600) = -1 EROFS (Read-only file system)
~~~

The last EROFS is at line54105. The final two lines are:

~~~text
--- SIGSEGV {si_signo=SIGSEGV, si_code=SEGV_MAPERR, si_addr=0x7fff4cad8ef0} ---
+++ killed by SIGSEGV (core dumped) +++
~~~

[trace-analysis.json](trace-analysis.json) records exact offsets, bounded
first/last excerpts and the counting definitions. The signal name occurs
twice in its delivery line, so three text occurrences do not mean three crashes.
The saved private-/tmp control returns0 with the original parallel/output-sync
options. This is evidence about host Make's temporary-file handling.

## Complete archive and independent readback

[original-evidence.tar.gz](original-evidence.tar.gz) is **1,180,831 bytes**:

- Git blob: `a7a9e4945f0412a9f8a5ee605f2f0d5fafbae28e`.
- SHA256: `3fe7327f0c1c77a6f1c0f4d94b11eafbb0f6cd63f722bbe6dc16ecbba1c5c342`.
- 60 original files, 13,622,939 bytes; 65 indexed entries including five directories.
- 45 unique content objects and one index: all46 tar members independently reopened.
- Every unique uncompressed member was compared byte for byte with its original
  file; all60 input files were independently rehashed afterward and unchanged.
- The actual uploaded archive Git identity equals the original file's independently
  computed identity.

The archive contains `index.json` plus `objects/<SHA256>`. The index maps the
original absolute paths, modes and identities to exact content members. It
preserves the 1,013,143-byte `materialized-source-inputs.json` and the
1,028,102-byte `input.json` in full, together with both multi-megabyte strace logs.

Selection was limited to:

1. Top-level original files in
   `/data/heptakernel-284970-build/brk-exact-git-5acb631-73`.
2. That directory's complete `execution74/`.
3. Complete `make-output-sync-diagnosis75/` and `make-output-sync-diagnosis76/`.

The source tree, tmp, every output-prefixed directory and execution77 were
explicitly excluded. The original sources and active new execution were not
traversed. Directory entries were recorded and symlinks would be preserved as
metadata without following them; this snapshot contains no symlinks.

[index.json](index.json), [archive-readback.json](archive-readback.json),
[report.json](report.json) and [git-transfer.json](git-transfer.json) preserve the
selection, each identity, independent member checks and version-pinned transfer.
Computed Git identities in the index do not claim that every original file was
separately uploaded; all member bytes are available in the complete archive.
Small original case reports are also retained under `original-records/`.

## Archive process provenance

The actual successful evidence-only job is `1a286f77da9-774e-3fa4`, exit0 with
empty stderr and confirmed durable terminal publication. Its driver, scope,
request, command, raw stdout/stderr and reports are preserved here.

The earlier archive request `1a286f53e7e-774e-3f8a` returned launch_unknown.
Same-key reconciliation did not relaunch it; both the job directory and task
directory were absent during those observations. The dedicated
`retire_unobserved` API subsequently fenced future execution under the original
launch lock. **Historical execution remains unknown**; process quiescence and
reversal of historical effects are not claimed. Do not replay that original
request. Its original request, start response, reconciliation failures and
immutable retirement receipt remain under `archive01/`.

The successful02 attempt uses a separate output directory. Its evidence driver
and all three original input scopes are unchanged. No original kernel test
outcome, threshold, source or acceptance flag was changed.
