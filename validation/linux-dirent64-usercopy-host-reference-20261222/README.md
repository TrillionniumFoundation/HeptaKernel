# Linux getdents64 page-boundary reference observations

This is the separate root campaign of 55 retained, actual Linux getdents64 calls from round R2 on an isolated private directory. The recorded host is Linux 6.18.64 x86_64 with 4096-byte pages. It is not an execution of the pinned Linux 7.3.10 kernel, and the host directory is not asserted to be an ext2 mount. This checkpoint executes and qualifies no HIA code or guest.

## Observed compatibility boundaries

The campaign retains a baseline enumeration, 43 writable-prefix cases, eight NULL-buffer cases at the start and EOF, a regular-file rejection, an invalid-FD rejection, and a high-32-bit count case. Ten cases return a complete record extent larger than the writable prefix. For example, the first 255-byte name needs 275 defined bytes but occupies a 280-byte aligned record; a writable prefix of 275 still returns 280. The five alignment bytes are not copied. Twenty-one EFAULT cases leave partial metadata stores in the destination. The NUL store precedes the name-body copy, so an inaccessible NUL can leave the name bytes unchanged after earlier metadata stores.

Start-of-directory count failures and pointer faults can advance the position to the first live opaque cookie. A NULL buffer at EOF returns zero for the four tested counts. Counts use their low 32 bits. The full-width cookies and every byte of both mapped pages are retained as original JSON text; none of those original files were decoded and re-serialized through JavaScript.

## Evidence and independent replay

`raw-evidence.tar.xz` is the immutable recovery capture of all sixteen original files, including both driver sources, the original R1 failure observation, R2 raw journal and compressed journal, process record, stdout, stderr, report, receipt, and the six private empty fixture files. The archive was captured after the primary workspace recovered; it preserves the original bytes rather than inventing a new execution. Its `RECOVERY-MANIFEST.json` identifies every file and mode.

R1 failed a driver assumption about the first record length. No complete R1 observation journal survived that first driver. Its actual syscall count is unknown, its qualification credit is false, and no missing observations are reconstructed. R2 uses the discovered first-record length and appends each observation immediately. R2 alone contributes the 55 retained calls in this checkpoint.

`original-report.json` and `execution-receipt.json` are exact copies from R2. `replay-review.json` records the root's separate pure replay: all 55 rows and 53 whole 8192-byte mappings (434176 bytes) agree with the field-store model. The model is calibrated from the observed baseline entry sequence and the zero-prefix first-live cookie. It checks this recorded host's contiguous-prefix behavior; it does not prove arbitrary scalar-store atomicity, concurrent unmapping, signals, SMP, or a future HIA implementation. Its own execution makes zero new subject syscalls, HIA compilations, HIA calls, or guest boots.

To repeat the pure review, extract the archive into a new directory, copy `replay.py` into that directory, and run `python3 -I -S -B replay.py`. Do not run either collector to reproduce a saved review: collectors perform new host syscalls and create their own fresh campaign directory. `replay-execution.json` retains the actual passing review tool result.

The separate four-call design packet is `validation/dirfd-owned-copyout-design-20261222/`. These observations support the field-wise three-phase copyout implementation work and leave kernel completion and default syscall adoption open.
