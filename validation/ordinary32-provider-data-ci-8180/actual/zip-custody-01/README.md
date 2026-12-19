# Original provider artifact ZIP custody

The fixed GitHub Actions artifact contains all **31 original provider payloads**. This packet closes their byte-custody gap. It adds a read-only ZIP verification to the previously published original data-recovery receipt.

The original workflow was not rerun. No provider or gate was loaded or called, no member was extracted into an executable scene, and the stopped ordinary32 native paths remain stopped.

## Fixed original and complete archive

| Field | Observed value |
| --- | --- |
| Repository | TrillionniumFoundation/HeptaKernel |
| Workflow run / attempt | 50423282054 / 1 |
| Original job | 155578569878 |
| Original head | 6b30d5e2d8c32135d00bc0f27a5f6d43ce131168 |
| Artifact ID | 17286762302 |
| Artifact name | ordinary32-provider-data-50423282054-1 |
| Whole ZIP bytes | 542,147 |
| Whole ZIP SHA-256 | b41d296e85f5169708f5d3e20caa8543c94b44ab9fc04fa0eee46467b4600ec5 |
| ZIP Git content identity | bd81fc348e8b1c2787fe4cd5fb7404e9daaceed0 |
| Members / complete uncompressed bytes | 39 / 2,658,820 |

The complete current run-artifact API response is retained in `fresh-artifact-api.json`. Its bytes are identical to the previously saved 786-byte API response, including the single artifact, original run/head, size, digest, and expiration fields. The API digest was checked before opening any archive member.

The dedicated `github_download_workflow_artifact` tool materialized this fixed artifact. A new Python standard-library GET read the resulting temporary file URL with a 25-second socket timeout and 35-second process alarm. It accepted exactly 542,147 bytes and the fixed SHA-256 before writing a fresh 0600 ZIP. The complete saved ZIP was then read back. The temporary capability URL is absent from all retained sources and evidence.

The first invocation of that small materializer received closed standard input and failed its URL assertion before HTTP or file creation. It is preserved in `acquisition-terminals.json`; the subsequent invocation supplied the URL on standard input and completed with exit 0, chunk `cea48e`. This was not a subject attempt or a workflow retry. A direct single-artifact metadata endpoint was unavailable in the connector; the supported complete run-artifact endpoint succeeded.

## What the ZIP adds

| Data scope | Prior log-based packet | After this ZIP verification |
| --- | ---: | ---: |
| Complete provider payloads held here | 0 | 31 |
| Complete provider bytes | 0 | 1,125,264 |
| Complete gate payloads | 2 | 2 |
| All selected payloads held here / bytes | 2 / 311,936 | 33 / 1,437,200 |
| Complete artifact files | Six complete log-transferred files | 39 |

The six prior log payloads were the CI report, restore report, restorer stdout/stderr, and the two gates. All six were compared byte for byte with their corresponding ZIP members, including canonical base64 decoding of the two previously retained gates. The gate files remain inert data.

The 31 providers preserve original graph indices 0 through 25 and 27 through 31. Index 26 is absent. The original index-29 plan remains 13,656 bytes with SHA-256 `0d11cb3f017fac9907f0ea80262c8bd485a2bf50eaf9fc1dbefad68226e0d283`; the original index-31 stack remains 8,144 bytes with SHA-256 `54b66119a893daf23f74eed527a13e07f79bf5275d952f4fec8175de216ca104`.

## Independent verification actually performed

The new `verify-fixed-zip-custody.py` reads only saved bytes and standard-library parsers. Its original terminal is retained in `zip-custody-terminal.json`: chunk `11ba0d`, exit 0. It does not import or execute project methods.

It binds the prior immutable READY, receipt, readback index, reports, and six payload representations to their complete size, SHA-256, and Git identities. It joins those records to the fixed artifact API and complete ZIP.

The entire ZIP is physically accounted for: local headers, deflate spans, data descriptors, central directory, and the terminal EOCD record. There are no duplicate or unsafe names, directory or nonregular members, encrypted entries, ZIP64 records, comments, prefix bytes, unexplained gaps, or trailing bytes. All 39 records carry regular-file 0600 permissions.

For every member, Python zipfile reads its complete payload and checks CRC32; a separate bounded raw-deflate read checks exact stream termination and produces identical bytes. Every full member identity matches the original wrapper inventory, with the final CI report matched separately because it is excluded from its own inventory. The six retained log payloads also compare directly.

The reader checks every provider against the original restoration report, original wrapper inventory and prior receipt. The 31-entry ordered result includes full identities and the original indices. The two gates are checked in the same manner. The physical ZIP inventory is preserved in the result, so these counts do not rely on filenames alone.

All inputs were reread unchanged. Only the ZIP, canonical base64 representation, new methods and reports were written; no archive member was extracted to disk. An earlier standard-library listing inspected the central-directory inventory before this complete verification.

## Retained files and trust boundary

`original-artifact.zip.base64` contains the entire original ZIP as canonical base64 plus one final newline. Its 722,865 bytes decode to the unchanged 542,147-byte archive. The local original ZIP remains 0600; repository publication uses inert text files with mode 100644.

`zip-custody-result.json` records all 39 member identities, all 31 ordered providers, both gates, six prior byte comparisons, and the complete original execution-start and execution-terminal records. `inputs.json` binds the prior committed receipt rather than treating a source READY as a fresh execution result. The earlier original result remains at `../receipt.json` and its earlier scope remains historically accurate.

This delta independently verifies custody of saved artifact bytes. The original 1,583-member, 52,818,184-byte archive restoration remains the earlier CI observation; this review did not unpack that original XZ archive or replay its restorer. The original successful job and report provenance are inherited from the pinned, previously reviewed original receipt and its preserved API/log evidence, joined here to the newly obtained fixed archive.

No provider ELF profile, typed graph, linked image, load mapping, native call, guest boot, kernel caller adoption, scheduler behavior, or full Linux rewrite is qualified by this ZIP result. The availability of all 31 provider payloads permits further authorized static data analysis only; it does not resume a stopped execution path.

ROOT remains the sole ref writer. This reviewer created immutable blobs and performed no ref update or workflow activation.
