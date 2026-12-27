# Runtime102 entry-stack controls: actual producer and saved replay

Both runs passed on ai395. This evidence qualifies the complete syscall stack
cohort and the explicitly adapted fault stack cohort for the retained
fault-controls runtime102 graph.

| Measurement | Actual result |
| --- | ---: |
| Syscall controls | 57 |
| Fault controls | 40 |
| Unchanged original mutation bodies | 89 |
| Native helper provenance counterparts | 8 |
| Independently regenerated controls | 97 |
| Saved cohort files compared in replay | 1,180 |
| Saved cohort bytes compared in replay | 518,527,803 |
| Guest boots, native subject calls, HIA compilations | 0 |

The eight mapped controls replace removed assembly CRx read/push mutations
with explicit mutations of the corresponding actual HIA helper reads and
stores. They compare the entire qualified native helper text after image
identities and loaded text hashes are refreshed. Their result is provider
provenance rejection, with no claim of native instruction execution.

## Retained evidence

`report.json` is a compact summary derived from the complete producer report
and the separate replay stdout. `producer-process.json`,
`replay-process.json` and `archive-process.json` are the durable process
service's terminal receipts. `producer-log.json` and `replay-log.json` retain
the service's captured output. `replay-command.json`, `replay.stdout`,
`replay.stderr` and `replay-exit-code.txt` are exact files from the independent
replay wrapper. All three durable jobs exited zero; their output is complete,
durable and untruncated.

| Process | Durable job ID |
| --- | --- |
| Producer and ten unit tests | `1a2b6f3c1a5-d253-3ca8d` |
| Independent full saved replay | `1a2b6fb2f22-d253-3cba7` |
| Complete archive and remote member comparison | `1a2b6fc142b-d253-3cbc9` |

The archive `raw/entry-stack-producer-r1.tar.xz` retains every original
produced control file and the three executing source files. It is 1,633,600
bytes, with SHA-256
`c5a9fedb634c105c77de9e6850c3c35bed3244bc25d95cc2c2ae8619b3384829`.
The archive contains 1,185 members, including `MANIFEST.json`; the source
files and produced files account for 518,959,359 uncompressed bytes.
All archive member names, bytes, hashes and modes were checked against their
remote original files and checked locally after transfer. The current three
executing source files also match their archived copies byte for byte.

The original complete producer report is `run/report.json` inside the
archive: 399,226 bytes, SHA-256
`b13cfc908e5911f9687f1f4a850b7384d8c44bd65e73988ed1580749713d181e`.
The independent replay compared all 1,180 files beneath `run/cohorts`,
including complete derived source files and their exact inverse contracts.

## Runtime and replay boundaries

The selected candidate report is
`/tmp/heptakernel-f6ac-cache/actual-r1/revisions/20261226T114632Z-ed0467259cea/build/report.json`,
SHA-256 `8bec5cefee810a03fb96619c7c43de76366b5c72c32eed1b5c5faba357102c5e`.
Its actual image SHA-256 is
`11bcfd4b7e908ce15a429b989cee1015092aed7ed351976cc4da4a9be83399ee`.
The original101 baseline is verified separately; no candidate report is
reshaped into the original schema, and no original verifier is replaced.

The exact replay command is retained in `replay-command.json`. It invokes
`tests/test_host_disk_init_fault_controls_entry_stack.py --verify-report`
from `/home/qq/hka51f-entry-stack-source-r1`, reading the producer report at
`/home/qq/hka51f-entry-stack-run-r1/report.json`. A new execution requires the
retained candidate, baseline, compiler/tool and source paths. Those external
dependencies are deliberately not represented as included archive content.

JSON replay normalizes the output directory and output-dependent receipt
hashes only after reading each receipt. Every output file is compared
separately; binary payloads compare directly. New or missing files, stale
receipts, altered outcomes and altered payloads fail.

Full runtime qualification and default promotion remain false. Whole-Linux
acceptance remains HOLD. The six-control standalone fault helper campaign is
separate and is not counted again here.
