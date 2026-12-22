# Original owned-open oracle rebinding: preserved review and correction

This small archive preserves the actual independent review that found the r1 boundary and a subsequent actual old-accepts/new-refuses comparison. It does not add guest, kernel-native, or compiler execution credit. Archiving performs file copies, hashes and archive readback only; no validation campaign was rerun.

## Recorded executions

1. **Independent r1 review.** `independent-review/raw-exec-result.json` is the original execution tool result (chunk `d86bbb`, exit 0); `stdout.txt` is exactly its `output` value. Its final `REBIND_PROBE` line records that the binding remained unchanged while both original runner functions read an alternate oracle whose `expected` callable differed. It also records no source-file modification and zero new guests. `raw-source-capture-result.json` and `captured-consumer-r1.py` retain the prior complete source capture. The complete original stdin script was not retained as a separate file; the execution was `python3 -I -S -B -`.
2. **Archived r1 versus corrected r2.** `comparison/report.json` is the complete actual comparison report. It binds the r1 source to the preserved r1 archive, records both old bindings, records the corrected refusal, and verifies restoration afterwards. `comparison/raw-exec-result-transcript.json` copies the actual execution tool response for this comparison (chunk `60fb81`, exit 0); it is a transcript of that already completed call, not another execution. The old source was loaded into a private ModuleType from the r1 archive. Its original repository `__file__` was retained only to resolve unchanged dependencies; no repository file was rewritten.

The observed old source is 36,587 bytes with SHA256 `02fd031fc8da2a8e41f90a6de854d9111baa51b846b6816b657ad022e17023da`. The corrected source is 36,669 bytes with SHA256 `5a9687a4ce481e8cde23c6a1be30ac8bf8f4dc1e79b803ecaebbc561a0d3906b`. The correction requires `original.oracle is oracle`. The matching source test creates a real alternate ModuleType, replaces `expected`, confirms both original functions see that module, and requires rejection.

The r1 source is present both as a captured file and inside `inputs/owned-open-source-r1.tar.xz`; the archiver checked they are identical. The new consumer and test are preserved under `source/`. Their ordinary 15-test execution evidence remains in the separate published r2 source-validation archive; this archive does not rerun or replace it.

## Reproduce later

`reproduce.py` is a minimal replay utility supplied for later use. It was not executed while assembling this archive. It requires a matching HeptaKernel checkout, such as commit `74ef39b20facb3fc4091371a9fe046ded2242ca2`, including the unchanged dependencies whose source digests the consumer itself verifies.

```sh
python3 -I -S -B reproduce.py --repo /absolute/path/to/matching/HeptaKernel
```

It checks the archived old and corrected source bytes, loads the old source into a separate namespace, demonstrates old acceptance and new refusal of the same module substitution, restores the original module, and prints a result. It does not execute a guest or a kernel-native function. It refuses optimized Python and a checkout with a different corrected consumer.

## Archive integrity

`member-index.json` lists every other member with byte length, SHA256 and archive mode. All archive members are regular files, use relative paths without `..`, and have mode 0644. There are no directory, symbolic-link, hard-link, device or special members. The index excludes its own digest to avoid a self-reference; the archive digest covers it. The external readback report records the complete archive-member inventory and byte-for-byte comparison against the materialized archive directory.

Both recorded probes are source-boundary evidence only. Full Linux acceptance and current103 guest qualification remain unchanged.
