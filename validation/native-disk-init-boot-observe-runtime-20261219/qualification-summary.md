# Runtime100 boot observation: frozen source and actual host evidence

The frozen source candidate is `6ecc1e90e29ef065b6a0885526fdd034226fe293`, tree
`a294db1e5193b83279b4963887235e9c08d7aaf8`, on
`codex/hia-ext2-boot-observe-runtime100-20261219`. It preserves the 99-object
predecessor and adds one ordinary HIA observation object. Five production calls
replace the caller-RSP, loader count/status and timer count/status writes. The
existing HIA descriptor coordinator retains its two publication boundaries.
The target has 100 objects and 34 assembly call sites.

These standalone executions used checkout
`01c4c6f0f3754033a7ffd2252bcb0b05f313da75`, the five exact original component
blobs, and the separately recorded production transport inputs. They were not
executions of the subsequently published full runtime100 candidate. All 18
integration-owned frozen files match the candidate upload manifest; this source
comparison does not retroactively change the execution identity.

## Completed executions

| Campaign | Actual result | Scope |
| --- | --- | --- |
| Original component build | COMPILED; exit 0; 1.046 seconds | Original source and closed one-object graph |
| Component host campaign | PASS; 903 native entries; exit 0; 5.986 seconds | 831 guarded returns, 70 protected refusals, 2 expected instrumented faults |
| Copied production transport | PASS; 232 cases; 448 observer entries; exit 0; 2.969 seconds | 16 caller-RSP cases, 108 loader cases, 108 timer cases |
| Independent saved-artifact readback | PASS; 521 host artifact files; exit 0; 0.930 seconds | Exact host and transport evidence rederived; 0 new native entries |

The two execution campaigns total 1351 native entries. The component campaign
includes 872 entries into the unmodified object, 29 compiled semantic control
entries and two deliberately faulting compiled controls. The transport adds
448 entries into the unmodified object. Its 216 controlled ordinary C provider
calls are separately counted and receive no hardware-provider credit. All these
campaigns have zero guest and privileged execution.

The transport compares all 544 payload bytes and 384 guard bytes in every case.
It observes wrapped counts and prior status at provider entry. Provider results
include `0`, `6`, `17`, `2^32`, `2^32 + 16` and `2^64 - 1`. High-word-only failures
retain the full value and take the failure path, preserving the loader/timer
providers' original 64-bit zero test. Callback action classification remains
separately authenticated by the retained dispatcher binding.

The observer has 3576 text bytes, a 352-byte ordinary ABI record, no external
relocations, and an independently measured 2440-byte export stack bound
(2448 bytes including one caller return address). These standalone measurements
do not replace the final-image boot-stack proof.

## Custody and execution locations

The five original component blobs remain byte-identical to
`0b1c068aaee0a6c56970568b5061263e996d3603`. The original host's 168 source inputs
remained unchanged before and after execution. Production fragments are copied
from the current assembly and bound against the linked host image before
execution. Source, compiled text, ABI, payload and guard receipts are reread.

Actual artifacts reside on configured host `ai395` under
`/home/qq/heptakernel-boot-observe100-951e7f116f9f/build`:

- `runtime100-boot-observe-native/report.json`
- `runtime100-boot-observe-host/report.json`
- `runtime100-boot-observe-transport/report.json`
- `runtime100-observe-saved-readback-v2.json`

`remote-artifact-receipts.json` records exact report hashes and file versions.
Readback job `1a290fed208-774e-a6ad` has an authoritative terminal receipt proving
exit 0, complete durable output and no stderr. Earlier launch
`1a290f64f34-774e-a64d` had an unknown transport outcome. Its original request
digest was retired under its original launch lock before the new key and output
were used. The immutable fence prevents future launch of that identity. Its
historical outcome remains unknown and earns no execution credit.

## Remaining qualification

Independent static review checked the 99-object prefix, fixed layouts, five-call
transport, retained descriptor owner, ordinary ABI tail, three bootcall metadata
contributors, receipt custody and qualification aggregation. Two startup
blockers were fixed before freeze: the CLI entry block now follows every
function definition, and the final builder gate requires 100 objects/34 calls.

At source freeze, the full runtime100 image, 322 changed-image rejection controls,
35-campaign qualification wrapper and original 82-target matrix remained pending
on the published candidate. Their subsequent executions have separate receipts;
this standalone evidence archive claims no PASS for those gates.
The four existing stack policies and capacities remain unchanged. Full Linux
and complete HIA rewrite acceptance remain `HOLD`.

`source-freeze.json` records the 18 integration-owned files.
`candidate-source-manifest.json` records the parent publication's complete
65-file source inventory. Evidence archiving does not modify frozen source.

## Offline evidence archive

The archive contains the 939 original remote artifact files, all 65 published
candidate source files, local custody receipts, and the independently reviewed
35/82 execution plans. Original reports retain their original execution paths
and source identity. Files under `candidate-source/` are a comparison snapshot,
not an assertion that the standalone campaigns executed the complete candidate.

The repository stores consecutive `evidence.tar.gz.partNNN` files, each at most
2 MiB, with `archive-manifest.json` and `verify_archive.py`. Run:

```sh
python3 verify_archive.py
```

The verifier checks every part, the reconstructed compressed stream, every tar
member, and the exact 65-source candidate snapshot. It does not extract or run
any archived program. To save the verified full gzip stream in a new file:

```sh
python3 verify_archive.py --reconstruct /tmp/runtime100-standalone-evidence.tar.gz
```

The complete gzip is retained locally under `build/runtime100-final-evidence/`;
it is not duplicated in the repository alongside its parts. Archive creation,
transport, and offline verification add zero native or guest executions.
