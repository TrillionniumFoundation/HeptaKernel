# Import-start: original native gates and complete guarded host campaign

The complete host campaign at source commit `504b3ec9ead0dab4409fd79b713c9d28b57a6758`
passed on AI395: **2,600 actual subject attempts, 2,599 ordinary returns, and one
expected fault control**. The original native build and its saved CLI verification
passed first. The host's own complete readback and a separate saved CLI invocation
both passed. No guest was booted by these campaigns.

This evidence preserves the two earlier failed attempts, their original source
identities, and a separately identified revised verifier. Failed attempts have
not been relabelled as successful executions of a later commit.

## Execution identities

| Attempt | Source commit | Native build | Original native saved CLI | Host | Whole job |
| --- | --- | --- | --- | --- | --- |
| R1 | `abb9aba42939795edef1c40ddd8d0313c665e1d6` | 10 compiles / 3 gates passed | Failed on JSON provider iteration order | Not attempted | Failed |
| R2 | `554f4d422a6a73053266709e293ca5ebbd61c413` | 10 compiles / 3 gates passed | Passed | 732 attempts and returns; 731 verified before the model mismatch | Failed |
| R3 | `504b3ec9ead0dab4409fd79b713c9d28b57a6758` | 10 compiles / 3 gates passed | Passed | Complete 2,600-attempt campaign and independent saved CLI passed | Passed |

The authoritative R3 job is `1a291c9a6e2-774e-b329`: succeeded, exit 0,
complete and durable output, no timeout, no cancellation, and zero stderr bytes.
`attempt-receipts.json` retains the original launch, terminal, and complete-stream
receipts for all three attempts and the independent revised readback.

The R2 partial counter is retained verbatim: attempted 732, returned 732, verified
731, records 2,927, phase `STARTED`. Those partial calls are not added to R3's
accepted 2,600-call qualification.

## The two minimal corrections

R1 compiled the actual compact caller and both original providers successfully.
The original saved verifier then failed because JSON serialization sorted provider
keys while its graph construction implicitly depended on dictionary iteration
order. Commit `554f4d4` makes that one assignment follow `CALL_TARGETS` explicitly.
All 106 original assertion ASTs and every other builder function were preserved.

An independent revised readback applied only that explicitly identified verifier
function to R1's unchanged source root, report, objects, and original source
binding. It passed two positive key-order variants and rejected two mutations of
the actual graph order. It did not rewrite R1's report, source hashes, or execution
status, and added zero compiles, native admission gates, subject calls, or guests.
R2 and R3 subsequently rebuilt from their own exact sources.

R2's real return for `request-bit-41` was `ENAMETOOLONG`; the finite Python model
incorrectly returned `EINVAL` first. The original importer checks operation,
offset, and count, then the declared path-length limit, before the exact packet
shape. Commit `504b3ec` changes only that order in the model. The original HIA,
providers, ABI, case generation, and host assertions were preserved. The complete
campaign was rerun from a fresh output directory as R3.

## Actual complete campaign

| Coverage | Actual calls or observations |
| --- | ---: |
| Ordinary complete-root calls: three geometries × (809 cases + 8 reused-root histories) | 2,451 |
| Controlled-provider calls | 124 |
| Protected inaccessible-root shape refusals | 24 |
| Expected fault control | 1 |
| Total R3 subject attempts | 2,600 |
| Total R3 subject returns | 2,599 |

The controlled-provider campaign observed 100 prepare calls and 10 import calls,
including 40 high-word prepare refusals. These are observations of the declared C
test doubles; they are not claimed as independently instrumented calls to the
original providers. The ordinary campaign uses the actual three-object HIA graph.

Each ordinary call binds a real 4 MiB ext2 disk, a 619-byte control root, and a
9,024-byte state root. The control root contains the original 512-byte runtime
region and the 107-byte request. All three complete allocations are disjoint and
have 32-byte guards on both sides. The finite oracle compares complete before and
after root contents. Three disk geometries use original fixture generation and
independent `debugfs` metadata observations. Twenty-four history calls reuse the
same control/state allocations and consume the exact previous outputs.

The four-phase journals record prepared, attempted, returned, and verified states.
The complete loaded native text and source inputs are checked again throughout
the original harness and at the end. Saved verification adds no subject-call
credit.

## Unchanged native graph and stack gates

Every attempt rebuilt the same graph shape: three ordinary objects, five ABI
records, two relocations, and three exports. Both original provider objects remain
byte-identical. The caller uses the already released compact producer; the source
closure has the original 53-input digest
`7a8f73d58d59ef31fefce625760caf7f6f280072c6c6441930e2c5c6e26d6ce2`.
Its independently qualified compiler executable has SHA-256
`cb51f78aa2ca0de5da8a413052610da94ba8a16c454991aaf6415c56657b2f1f`.

All exports were measured from the complete actual object graph. The original
65,536-byte reservation and `3 × (C + 8) + 4096` bound were retained:

| Export | Measured C | Required stack bytes |
| --- | ---: | ---: |
| `native_disk_init_import_start` | 20,440 | 65,440 |
| `native_disk_init_import_prepare` | 1,960 | 10,000 |
| `ext2_vfs_import` | 20,024 | 64,192 |

The R3 native report is 148,985 bytes, SHA-256
`8e1ccdf354738ed47738b2017faad61cc2d02d056b728254980effcdfbf9fd59`.
The R3 host report is 294,090 bytes, SHA-256
`ca7b3f76b579e9bd6571f3ae4136b68ceb364942135d98fb73d17c8f98d5a93a`.
Both reports are preserved in full inside the priority archive.

## Archive and independent verification

The original collector authenticated 2,633 regular files or symlinks totalling
179,779,672 regular-file bytes. It checked 186 R1, 192 R2, and 192 R3 source files
against their exact Git blobs. Every original path, byte digest, relevant stat,
and source identity was checked again after compression. Symlinks were recorded
without following their targets. Empty-directory metadata is outside this archive
scope.

`priority-with-reports.tar.xz` contains 2,603 members and includes every original
JSON report, every native artifact, all source snapshots and orchestration files,
and the complete phase journals. It is 1,664,280 bytes with SHA-256
`ac956b528638360cb7df57c4e3c858db6344b1a2e129a4b78fc8242a16215219`.

Thirty larger binary host payloads remain in the complete remote archive,
`/home/qq/heptakernel-import-start-originals-r1-r3-951e7f116f9f/full-originals.tar.xz`.
That archive contains all 2,633 members, is 14,084,116 bytes, and has SHA-256
`441ae34790d96a2d128f7549eadd853b7c306f08ad5106d50cbac66c58aa50a6`.
Its complete compressed stream, uncompressed tar stream, and every member were
independently read back on the execution host. The complete remote archive is not
represented as an already downloaded or published local artifact in this checkpoint.

`transfer-manifest.json.xz` preserves the complete manifest, including the exact
omitted-file inventory and full-archive identity. The collection and transfer jobs
both have authoritative succeeded/exit-0 terminal receipts. Neither utility runs
a compiler, guest, or native subject.

Verify the downloaded priority package without executing archived programs:

```sh
python3 -I -S -B verify_archive.py
```

If the complete archive is independently retrieved, verify it with:

```sh
python3 -I -S -B verify_archive.py --full --archive /absolute/path/full-originals.tar.xz
```

## Scope still pending

This is standalone native and host evidence. Production linking, final ELF
physical/root permission bindings, the complete runtime101 boot stack proofs,
guest execution, and full Linux acceptance are not established by these results.
The separate runtime101 native job uses its own frozen source and execution
identity; no result from that job is inferred here.
