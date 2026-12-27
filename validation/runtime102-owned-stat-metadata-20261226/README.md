# Runtime102: complete original owned-stat metadata execution

**The r3 campaign and a separate fresh-process full readback both passed.**
This qualifies one original ordinary-native target,
`test-disk-init-owned-stat-metadata`, against the explicit runtime102 image.
The reference producer and metadata consumer mains, their models, and their
validators were unchanged. Full Linux acceptance remains **HOLD**.

## Actual execution

| Measurement | r3 result |
| --- | ---: |
| Original mains completed | 2 |
| Original runtime consumers qualified | 1 |
| Whole provider objects bound into the verified runtime102 image | 21 |
| Frozen execution source files | 642 |
| Original metadata consumer source files retained | 222 |
| Original reference producer source files retained | 49 |
| Complete ordered fixtures | 33,321 |
| Pathname / `newfstatat` fixtures | 18,645 / 14,676 |
| Packet-provider calls | 33,321 |
| Normalized metadata calls | 33,321 |
| Original pathname-owner calls | 18,645 |
| Incorrect-normalization controls | 6 |
| Native calls in the original metadata main | 85,293 |
| Additional original reference prelink-gate calls | 1 |
| Total native calls in this campaign | **85,294** |
| New HIA compiler executions | Views 2; Core 1 |
| Ordinary reference-build tool invocations | `ld` 2; `nm` 4 |
| Guest executions / privileged host calls | 0 / 0 |
| Original Make invocation | false |
| Focused admission and refusal controls | 12 passed; 0 skipped |

The original main checked 708,442,176 root bytes and 32,752,512 canary bytes.
The pathname reference build took 0.316 seconds and the original metadata
main/wrapper took 276.146 seconds on this run. These are process wall times,
including original verification, model work, and trace writing; they are not
kernel performance measurements.

The adapter derives the fixture catalog from the unchanged source. Its full
ordered input/model catalog SHA256 is
`7f0114104e372162570625f0868bcd2578c7acf465f6f09ce7ec124d384c123f`.
All four originally declared pathname semantic upgrades were retained. Every
other original native pathname differential remains exact.

## Execution and readback identities

| Evidence | Bytes | SHA256 |
| --- | ---: | --- |
| Runtime102 report | 3,245,702 | `8bec5cefee810a03fb96619c7c43de76366b5c72c32eed1b5c5faba357102c5e` |
| Runtime102 `guest32.elf` | 2,519,212 | `11bcfd4b7e908ce15a429b989cee1015092aed7ed351976cc4da4a9be83399ee` |
| r3 aggregate report | 1,161,284 | `c0221c14767a911b53c1e838548595e52e1bc9fbf08d121ccaa608f6132c5df1` |
| Original metadata report | 73,129 | `03a85ad46d5f124db1331b2a80eda788b28d86351180c6b97771f837522ee313` |
| Original reference build report | 48,541 | `fd9a748d942674e08d85c682c7e65ed002cd09a291b1f2150934629e949148b9` |
| Complete original gzip trace | 33,421,949 | `0d568356a21c2f69996c8867617ff58db70996b34f3c14099f227ede00848184` |
| Complete evidence archive | 5,990,812 | `9dc8b882f4b34f8696c619549c9840cbf4061179d5b53d70a0f02a1eb2227829` |

The actual execution used durable job `1a2b587ceb7-d253-38fc7` on `ai395`.
Fresh-process full readback used `1a2b5924838-d253-391b5`. Both authoritative
terminal states report success, exit code 0, complete and durable output, no
timeout, and no automatic retry. Their exact receipts, commands, counts, and
scope are in [execution-evidence.json](execution-evidence.json).

Fresh readback reverified the complete external candidate and original
provider graphs, both original reports, all original artifacts and source
snapshots, all 33,321 trace rows, and the six saved normalization-control
records. It reread the original 85,294 native calls and three HIA compilation
records. It performed **zero new native calls, compiler/linker executions,
or guest boots**.

## Complete archive and independent local verification

[`runtime102-owned-stat-metadata-evidence.tar.xz`](runtime102-owned-stat-metadata-evidence.tar.xz)
contains **976 regular-file members**. `MANIFEST.json` gives the exact size,
SHA256, and original path of every other member. The archive contains all
**937 newly produced run files**: 936 artifact files plus the aggregate report.
This includes every source snapshot, both repeated reference compiler outputs,
the locked prelink artifacts, libraries, original reports, selection receipt,
process logs, and the complete original gzip file. XZ is an additional lossless
compression layer; the original gzip bytes were not transcoded or regenerated.

Supplementary members retain the fresh readback and unit logs, source
materialization receipts, source check, five matching adapter/recipe files,
and superseded-run diagnostics. The complete external runtime101/runtime102
build trees are not duplicated; their exact receipts and original paths
remain prerequisites for full runtime readback.

All 976 members were independently read and hash checked remotely and after
the 92-chunk pinned-version download. Local verification also checked all 642
snapshot bindings, the five current adapter/recipe files, and all 222 current
original consumer sources against the retained bytes. It then streamed and
replayed every one of the 33,321 trace rows against the unchanged local models.
Library loading and subprocess creation were guarded against during that
model replay. The result is
[local-archive-readback.json](local-archive-readback.json).

Repeat the local archive and complete model check from a checkout with the
matching retained sources:

```sh
python3 -I -S -B \
  validation/runtime102-owned-stat-metadata-20261226/verify-archive.py
```

This local check verifies the archive and saved model payloads. It does not
claim another native execution or a local revalidation of the external
runtime build trees. Full runtime readback used the separate recorded process
on `ai395`:

```sh
TMPDIR=/home/qq/hkdc873-stat-metadata-tmp-r3 \
python3 -I -S -B \
  /home/qq/hkdc873-stat-metadata-source-r3/tests/test_host_disk_init_fault_controls_stat_metadata.py \
  --verify-report /home/qq/hkdc873-stat-metadata-r3/report.json
```

The frozen actual output is `/home/qq/hkdc873-stat-metadata-r3`; its exact
source tree is `/home/qq/hkdc873-stat-metadata-source-r3`. The latter was
materialized from reviewed base `3bb6b2f237e939426e1746c9a7c8b999dc973022`
and the explicitly retained adapter updates. All 6,831 source-materialization
files were checked before execution. Its public Makefile contains exactly the
one-line repair from `c7fa2202812338cc863562353b5ffdd3e69b1690`.

## Scope and preserved limits

Normalization and input-page copying remain host authored. The new pathname
reference object remains host only. The original runtime101 report is passed
to the original wrapper; the adapter independently binds the unchanged whole
provider objects into the complete runtime102 image. No old guest credit,
another image's results, or partial case set is promoted.

The trace retains complete normalized stage/state payloads. It does not
retain raw canaries, packet-provider output buffers, or the complete original
pathname-owner output buffers. The six controls retain statuses and detection
claims, not complete raw output buffers. The saved reader preserves the
unchanged main's live assertions and explicitly reports zero saved guard
bytes, zero saved packet-call outputs, and zero saved original-path stage
outputs. It does not invent missing payloads.

The public Make repair concerns the `normalized-open`/explicit-wrapper route:
that wrapper accepts `PASS`/`BUILT`, whereas the independent producer returns
`COMPILED`. The default `frozen-open` Make route already selected direct
`$(PYTHON) -B`; it was not necessarily failing. This campaign directly ran
the unchanged producer and then explicitly wrapped the unchanged metadata
consumer. `original_make_invoked` remains false.

r1 and r2 both completed actual original execution, and remain immutable at
their respective `/home/qq/hkdc873-stat-metadata-r1` and `-r2` roots. r1 was
superseded by exact snapshot-path/protected-output admission. r2 was
superseded by exact full-recipe admission and the new run with the public
recipe repair. Their real reports and source versions are retained as
diagnostics. They receive no additional current target credit; **r3 is the
qualifying campaign**.

Actual frame normalization, owned-page transport, guest execution, the
complete 83-target matrix, default-profile promotion, and full Linux
acceptance are not qualified by this host campaign. See
[the adapter documentation](../../docs/disk-init-fault-controls-stat-metadata.md)
for source roles, refusal checks, and execution commands.
