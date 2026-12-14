# Runtime98 IST1 receipt consumer failure — source 8e6a821

## Observed result

[Run 49379607604](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49379607604) / [job 151974351332](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49379607604/job/151974351332) finished **failure** for exact source `8e6a821b010d1954c0554dfd10cea13a91554f8d`. The job ran from 2026-12-14T20:23:07Z to 2026-12-14T20:48:23Z. The preceding build and separate static fault-stack proof step completed successfully; the following CI receipt step failed before publishing its report. This evidence does not assign a whole-runtime PASS to this source.

The complete original job log is retained without timestamp or ANSI stripping: **198001 bytes**, SHA-256 `d4beb24320efb41fbe1e0df48b0f6ff6e6d81c463e8561ec3cb082be095cff47`. The API metadata and complete workflow snapshot are retained alongside it. `fault-stack-stdout.json` contains the exact JSON text extracted from log line 1757, followed by one newline; it is a stdout observation, not an independently extracted artifact member.

## Exact first failure

Log lines 1801–1804 report `AssertionError` at Python stdin line 8 and process exit 1. The receipt script printed in the same log identifies that line as:

```python
assert controls['schema']=='heptakernel.disk-init-fault-stack-controls.v1'
```

The same source commit's producer, `tests/test_disk_init_fault_stack.py`, defines `SCHEMA = 'heptakernel.disk-init-fault-stack-controls.v2'` at line 27, initializes the report from that constant, and writes the report in its finalization path. The exact workflow consumer is at line 174. `schema-binding.json` binds the complete input identities, producer excerpts and complete receipt script. This source-backed mismatch explains the observed first assertion. It is not a native linker, stack-capacity, control-count or guest failure.

The original producer's PASS JSON was printed at 20:46:53.3216384Z; the receipt assertion failed at 20:46:53.6490494Z. None of the receipt assertions after stdin line 8 are claimed to have executed, and the final CI receipt file was not reached. A repair must retain exact v2 semantics and all existing assertions; this evidence commit changes no implementation, test, workflow or ref.

## What actually passed

The job log first records publication of a verified runtime report. The subsequent static campaign printed **59 rejection controls**, publication kind `hia-fault-publish-v1`, initial stack 176 bytes, capture 208 bytes, publisher transitive bound 2,216 bytes, fatal transitive bound 3,808 bytes and maximum stack 3,984 bytes. The unchanged accounting gives `3 * 3984 + 4096 = 16048 <= 16384`. This campaign reports **0 QEMU boots** and `runtime_qualified=false`.

These are the original static campaign's observed results. They do not grant nested-fault, recovery, new guest, complete runtime98 or full-Linux acceptance. The preceding compiler qualifications have their own observations in the raw log; their ordinary host calls are not recast as fault-subject or guest execution. Evidence preparation itself ran no repository, native or guest program.

## Retained artifact identity and limits

GitHub reports artifact **16808131231**, `native-fault-stack-8e6a821b010d1954c0554dfd10cea13a91554f8d`, **544727301 bytes**, digest `sha256:dcf98a40eb70da0bb71b86718e0b48467c974cdde64d7ae526980e30d1ddf8df`. The upload section of the raw log records the same identity. The whole ZIP and its members were not independently downloaded, hashed or extracted in this evidence collection; the API identity is preserved without claiming that extra verification.

The separate ext2 full-matrix run for the same source is outside this receipt-failure evidence. Its eventual result must be recorded under its own run and source identities. Full Linux acceptance remains **HOLD**.
