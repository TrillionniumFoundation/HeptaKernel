# Original kstrtobool HOST raw evidence

The original ordinary native job returned **528,416** calls, and the original SAVED phase rechecked those records. This directory preserves both complete HOST streams through lossless XZ archives. The archive operation added zero subject calls, zero source tests, and zero guest or default-runtime executions.

| Original stream | Original bytes | Original lines | XZ bytes | Stored parts |
| --- | ---: | ---: | ---: | ---: |
| journal.jsonl | 94,598,288 | 1,056,832 | 902,516 | 2 |
| observations.jsonl | 491,015,464 | 528,416 | 2,031,384 | 5 |
| Total | 585,613,752 | 1,585,248 | 2,933,900 | 7 |

The original archive producer read both complete existing files, counted their newline bytes without parsing JSON, compressed each with XZ/CRC64, and completely read back decompression. The original SHA256, byte counts and newline counts matched. Before/after source mode and version were unchanged. Root independently verified the original process identity, all13 complete durable files, the exact report, and45 version-bound binary pages. Every stored binary part has an actual Git create response and a complete original-page capture.

## Reassemble

Run from this directory:

```sh
cat archives/journal.jsonl.xz.part-* > journal.jsonl.xz
cat archives/observations.jsonl.xz.part-* > observations.jsonl.xz
xz -dc journal.jsonl.xz > journal.jsonl
xz -dc observations.jsonl.xz > observations.jsonl
sha256sum journal.jsonl.xz observations.jsonl.xz journal.jsonl observations.jsonl
```

| File | SHA256 |
| --- | --- |
| journal.jsonl.xz | 0dd7cf53f9f5ced8c3424b973e7ae055ad194d007018328722d082422b41a0c3 |
| observations.jsonl.xz | a39b261c95f66a23765dce73354f55f2174e7a95c758f39cdbfe2577729de10d |
| journal.jsonl | 820ddbc64695ef8d025d98f0c17597649b3c7ab10e70fc9f025294224f31c045 |
| observations.jsonl | 14d9b13e0508f142863a9ce9ec6ba339bb811bbf19e5f27dd6ad5bc86462a7e4 |

The whole-archive Git IDs in the review are computed identities for reassembly. The actual stored objects are the seven ordered parts. Original decimal JSON/JSONL text, including unsigned64 values and nanosecond fields, was never parsed and rewritten by the archive producer.

## Process and recovery

Archive job: `1a2a71bf763-d253-19cbe`; original exit0, complete314-byte stdout and empty stderr. The13 durable originals total49,592 bytes. `original-process-records.json` preserves the actual responses and full text readbacks; `original-captures/` preserves every binary page, actual create response and before/after metadata.

The tool runtime was replaced during collection. The already completed producer was not restarted. Root recollected the same immutable files, retained fresh actual read/create receipts, and used those complete receipts for this publication. Earlier unreported partial captures are not treated as evidence.

The previous native evidence remains bound to its frozen private runner. This evidence closure does not qualify the new shared27 runner or complete a Linux source family, syscall, boot gate, or default runtime. All659 family,422 syscall and17 whole-system gate statuses remain unchanged.
