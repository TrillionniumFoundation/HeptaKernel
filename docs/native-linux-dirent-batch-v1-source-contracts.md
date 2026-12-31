# LP64 legacy getdents: pure source-contract runner

**SOURCE_ONLY_UNEXECUTED.** Root owns first materialization, execution and publication. No host job, candidate import, Python AST, model/test, compiler, decoder, FFI, target, guest or Git ref operation occurred during preparation.

## Immutable source package

| Role | Git blob | Bytes |
| --- | --- | ---: |
| Controller | 8bc13e498b5e965796cc7e7b707aa573ca257176 | 38654 |
| Input manifest | 4036ccb1249571fe31ea07bc252da99d6dc47ea0 | 8470 |
| Exact 16-edit forward/inverse delta | 83ea5a4939660bea017cc8562aeda2e022ecb6cd | 21678 |
| Independent FD source review | b6e39bc63267bd14437fa067d6b156813180c7b6 | 7833 |

Canonical controller: `tools/run_linux_dirent_batch_v1_source_contracts.py`.

Controller SHA256: `fc52e205f483bc60a01137efd48480cdbdd5b757b241183eadd7a0284d6b196c`.

Manifest SHA256: `bfa29bfbc3b82c38f5375b218e89e30c083c25ad2454001a16e9bbe34fa9e040`.

The unchanged provider is ppoll runner `735f402ffcfdc876dfc17b87f3748a2c9f67a3e0`. Root reported its first desktop fixture gate passed; this preparation did not rerun it. The delta reconstructs both complete source versions byte for byte.

The new manifest binds source freeze `995c672471bb50f196cf873656bd03c6139cc97b`: exactly 19 source files / 290276 bytes, required mode 0644. Full component source history is `73bea80420e78455e7ed92df4d2953af5269bccc`; component source review is `b58c8b7005de229d4b06cea3231a833d4f760ce4`.

The fixed interpreter is /usr/bin/python3.12, 8014048 bytes, mode 0755, SHA256 `665275d9e92ca17f6d04903b20c235ff1071d121c0a920ce1e08b6f234c7091a`. Its actual bytes are checked; no compiler discovery or qualified-tool restoration is required.

## New paths and exact command

Source root: `/tmp/heptakernel-0095-dirent-legacy-source-r1/worktree`.

The controller and manifest remain outside that worktree. Their actual modes/stat endpoints are recorded and must remain unchanged; no editor default mode is assumed. Source modes and Python mode are explicit requirements.

```sh
/usr/bin/python3.12 -I -S -B \
  /tmp/heptakernel-0095-dirent-legacy-source-r1/run-source-contracts.py \
  --manifest /tmp/heptakernel-0095-dirent-legacy-source-r1/source-inputs.json \
  --manifest-sha256 bfa29bfbc3b82c38f5375b218e89e30c083c25ad2454001a16e9bbe34fa9e040 \
  --self-sha256 fc52e205f483bc60a01137efd48480cdbdd5b757b241183eadd7a0284d6b196c \
  --output /tmp/heptakernel-0095-dirent-legacy-source-r1/source-contracts-r1
```

Argument order is fixed. Output must be a fresh `source-contracts-*` sibling. Preserve an existing or failed output; do not retry in place or retry an ambiguous launch. Startup refusal can precede report creation, so root must retain the original request and complete process/stdout/stderr receipt.

## Import and execution boundary

All 19 sources, self, manifest and Python are frozen before project import. Reads require ordinary canonical paths, no symlink following, exact bytes/SHA256/Git/mode and stable lstat/fstat endpoints. Copies of the exact inputs are retained in the fresh output.

Only three project modules load, in order:

1. `author_linux_dirent_batch_v1`
2. `linux_dirent_batch_v1_cases`
3. `test_linux_dirent_batch_v1_source`

The actual stdlib dependencies argparse/hashlib/json/pathlib/copy/re/struct/sys/unittest are preloaded. All 19 inputs are readable for the author checks; only the three Python modules may be project compile/exec filenames. HIA, C, JSON, provider and documentation files remain data.

The audit rejects processes, ctypes, network, extra project imports, unbound code and filesystem mutations. The reviewed contracts contain no HIA VM or AST calls. This is an audit of reviewed code, not a hostile-Python sandbox, and does not claim Python's own implementation has no native code.

## Actual result accounting

The exact 24 method IDs and their order are fixed before execution. Each start, outcome, subtest and stop is recorded; suite-level failures and actual testsRun are retained. Skips, expected failures, extra/missing methods, cancellation, audit rejection or input changes cannot yield PASS.

48 ordinary hand fixtures plus 5 retained steps are 53 distinct prepared fixtures, not an actual call count. The runner deliberately records `actual_model_calls=null` and `model_call_count_status="NOT_COUNTED_BY_THIS_RUNNER"`. Do not report 53 actual model calls from this gate.

An actual PASS would establish source/text/integer-model contracts only. It supplies no new HIA/C execution, native qualification, syscall 78 routing, kernel image, default adoption or guest evidence.

## Retention and first failures

A complete run declares 25 ordinary files plus report.json: 19 source copies; input-manifest.json and controller.py; tests.stdout/tests.stderr; test-events.jsonl/execution-events.jsonl. Journals are read back against the recorded events. Inputs are checked again before audit closure; full output byte identities are retained.

The inherited INT/TERM protocol preserves the first exception separately from finalization errors, blocks terminal signals while sealing, records a final pending-signal cutoff and holds the mask until exit. Partial outcomes and raw failures remain evidence. External operator captures are still required.

No original poll context, UNKNOWN job, timecounter uploader, private sidecar or old native campaign is accessed. No branch or tag moved. Two guide-writing tool attempts were explicitly aborted before dispatch and produced no file/object; this is the first retained guide version.
