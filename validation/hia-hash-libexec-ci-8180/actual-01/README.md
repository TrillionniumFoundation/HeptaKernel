# Original integer and byte hash component results

Both original jobs of the new libexec-path campaign completed their finite native validations successfully. This packet preserves the complete original run/jobs/artifact API responses, complete job logs, both original artifact ZIPs, unmodified reports, and complete output bytes.

A new independent data reader joined these originals and checked every archive member, all log-transfer frames, command start/launch/result records, source/input bindings, full expected stdout, ownership closure, and saved object-to-image text/ABI equality. It **did not rerun a compiler, unit, project method, workflow, loader, or guest**.

## Fixed original execution

| Field | Value |
| --- | --- |
| Repository / branch | TrillionniumFoundation/HeptaKernel / codex/hia-shared-vm-8180 |
| Run / attempt | 50430077468 / 1 |
| Head | d9ca4fda83fe0135406cfcaaed099bdde9c62200 |
| Workflow | .github/workflows/hia-hash-libexec-once.yml |
| Campaign | hia-hash-components-8180-libexec-01 |
| Server run conclusion | completed / success |
| Integer job | 155601084947 |
| Byte job | 155601085202 |

Both server job records contain nine completed successful steps, including the bounded component validation, source recheck, complete saved-output readback and artifact preservation. The original reports independently bind all nine GitHub context fields to this run, attempt and head.

The earlier failed campaigns remain separate historical records. This packet concerns the new libexec campaign; no earlier job was retried by this review.

## Actual finite component outcomes

| Measurement | Integer | Byte |
| --- | ---: | ---: |
| Original report status | PASS | PASS |
| HIA compiler attempts / launches | 2 / 2 | 2 / 2 |
| GCC attempts / launches | 1 / 1 | 1 / 1 |
| Native attempts / launches | 1 / 1 | 1 / 1 |
| All four original command exit codes | 0 | 0 |
| Native return checks | 479,625 | 60,360 |
| Native stdout bytes | 360 | 203,120 |
| Negative controls | 5 | 8 |
| Result fingerprint | 5436f0118631dc59 | 299bdae3f639413c |

The integer fixture covers 196,728 raw32, 136,296 checked32 and 146,601 checked64 returns. Of its 479,625 checks, 476,728 are in the defined Linux reference domain and 2,897 exercise invalid adapter inputs. The four group counts sum to the same total.

The byte fixture records 4,032 vectors, 24,192 ordinary returns, 35,784 short-view returns, 336 huge-short returns and 48 additional FFI returns. It records 4,040 Linux reference calls, 4,032 bit-oracle checks and 494,075,904 source bytes compared. The complete 203,120-byte stdout, including all saved vector output, matches the fixed expected file; acceptance did not depend on the final summary line alone.

Each original command has matching PREPARED, LAUNCHED and result records. Both original compiler outputs are byte-identical to the saved subject object. Every command reports exit 0 and an empty stderr. The result and start/launch records agree on argv, environment, cwd, input identity and PID. Each command closure and the final owner closure reports all owned children terminated and reaped, with no cleanup signals or extra reaps. The original ownership-start record has an empty initial child set.

These are observations of the preserved original CI records. This collection performed zero new subject calls.

## Complete archive custody

| Artifact | Integer | Byte |
| --- | --- | --- |
| ID | 17290140216 | 17290260409 |
| ZIP bytes | 2,213,339 | 2,330,525 |
| ZIP SHA-256 | 8f5c43e40ffd1d8280bb7b30cfbc07e07452112339693fbf67aee761c4f14256 | 77191af68afab8ad4a2956bfa1f0098fc85d99adc0db51cd0958e40cd208f421 |
| Members | 89 | 90 |
| Complete uncompressed bytes | 11,189,367 | 11,633,499 |

The dedicated artifact-download tool obtained each fixed original ZIP. New standard-library materialization checked its complete API size and SHA-256 before saving a fresh 0600 copy, then reread it. Temporary download URLs are not retained. Both archive files are preserved as canonical base64 plus a final newline.

The independent verifier accounts for every physical ZIP byte, including local headers, raw-deflate streams, data descriptors, central directory and EOCD. All 179 members are unique, safe, regular-file entries. CRC32 is checked by a complete zipfile read and explicit comparison; an independent bounded zlib read checks the complete stream and its termination. There are no encrypted entries, directories, prefix or trailing bytes, unexplained gaps, comments or ZIP64 records.

The complete identity and original permission mode of every pre-report member matches the original scene inventory. The final report is matched separately because the inventory precedes it. The result contains exact per-component inventories and preserves all original bytes in the ZIP; no compiler, executable or project source member was extracted and invoked.

For each job, the log protocol reconstructs report.json, subject.o and native from strict BEGIN/PART/END frames, verifies every part hash, offset, index, canonical base64 string and whole-file identity, then compares all three byte for byte with the corresponding ZIP members. The job's final wrapper record matches the complete report identity and exact attempt/launch counts.

## Input, tool and restoration bindings

The saved request, runner source and workflow retain their original immutable Git identities:

- Request: 0e0a1d3fc2a347e34bbf9b909053376bbb6b9955.
- Runner: af838fa49be041bbd77a354100affba73acfe5a8.
- Workflow: e85bc45698e8c38ef808d0fdd61a79a4fcaa24e3.

All selected repository input identities in each report match this frozen request. Complete copied source, fixture, reference headers, expected output, metadata and helper bytes also match their fixed inputs. No project source was imported by the independent reader.

The original host observation resolves GCC to /usr/bin/x86_64-linux-gnu-gcc-13 and its helper directory to /usr/libexec/gcc/x86_64-linux-gnu/13. The six tool identities agree between the original admission and postcheck records. Their complete host payloads are not all included in the artifact, so this packet does not independently reconstruct a complete GCC SDK or runner image.

The original HIA compiler payload is included and byte-bound. All 49 restored data copies match the original restoration inventory, including all 43 qualification inputs and snapshots and four complete identical compiler copies. Their prior qualification is preserved as recorded evidence. This review did not unpack the old compiler archive or replay its qualification.

## Independent saved ELF comparison

| Saved-data check | Integer | Byte |
| --- | ---: | ---: |
| Complete subject object bytes | 3,176 | 8,824 |
| Whole HIA text bytes | 1,316 | 7,716 |
| Whole HIA ABI bytes | 992 | 352 |
| Source-expected exports | 3 | 1 |
| External relocations | 0 | 0 |
| Original native image bytes | 22,008 | 29,872 |

The new reader independently parses the saved ELF headers, sections, symbol tables and program headers. It constructs the complete metadata bytes from the frozen typed contract and checks them against the expected hex file, subject object and linked image. Every export anchor has the matching name, type, size and relative address. The whole subject text appears unchanged at the anchor-derived image address, and the image has one non-executable GNU stack program header.

This is a complete comparison of saved component text and ABI bytes. It is not a runtime memory snapshot or a formal proof of compiler semantics.

## Review and file layout

`verify-original-success-data.py` is the new independent reader. It imports only Python standard-library data facilities. The original terminal, chunk `3adee9`, exit 0, is retained in `independent-review-terminal.json`. The complete result is `independent-original-result-review.json`.

The original component reports are `integer-original-report.json` and `byte-original-report.json`. The complete native stdout files are separate text leaves. Both subjects and native images are separately retained as base64 data and are also present unchanged in their full ZIPs. The inventories map all remaining original members. Source, request, workflow and complete API/log originals are retained without JSON reserialization.

Python integer parsing preserves large recorded integers exactly. All local input files were reread unchanged after the complete verification. The prior preliminary inspection only copied the two report byte strings as 0600 data; it did not execute their contents.

## Qualification boundary

This closes the original finite ordinary component validations for the integer-hash and checked-byte-hash candidates. It does not establish exhaustive input coverage, production kernel caller adoption, scheduler or guest behavior, a complete dynamic toolchain, full Linux compatibility, or a complete HIA Linux rewrite.

The previously stopped ordinary32 native loading/owner path remains stopped. This packet contains saved evidence only; it is not permission to restart that path. ROOT remains the sole ref writer, and this reviewer has created only immutable blobs.
