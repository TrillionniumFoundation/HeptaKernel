# Bool SOURCE17: complete lossless raw-data archive

The four original SOURCE17 JSONL streams are now retained as complete, reversible XZ bytes. The root-started archive job `1a2a6cb432f-d253-1912b` exited 0 with the complete original stdout (312 bytes) and empty stderr. All 13 durable process files are retained.

| Original stream | Rows | Original bytes | Complete XZ bytes | Published binary parts |
| --- | ---: | ---: | ---: | ---: |
| observations.jsonl | 528416 | 476885432 | 3854056 | 8 |
| golden_observations.jsonl | 440 | 391600 | 6284 | 1 |
| refusal_observations.jsonl | 32 | 63455 | 1116 | 1 |
| private_json_observations.jsonl | 1603 | 3200222 | 27940 | 1 |
| Total | 530491 | 480540709 | 3889396 | 11 |

## Evidence and byte preservation

The original producer streamed all four input files, compressed them using the Python standard library with FORMAT_XZ / CHECK_CRC64 / preset 6, and fully decompressed each result. Every decompressed byte count, SHA256 and newline count equals the observed original. The original source report, input manifest and selection, including the complete 33-source declarations, remained bound and unchanged.

The collector then read all 3,889,396 compressed bytes through 66 original H pages. Each page is pinned to the saved file version and checked for offset, byte count, chunk hash and EOF. All eleven binary Git creates have their original successful responses retained inside the corresponding text readback capsule. All eleven text capsules were read back in full. The four complete compressed hashes were independently recomputed from the transferred parts, and final H metadata exactly matches each initial file identity and version. No binary UTF-8 Git read is claimed.

`manifest.json` gives every original and compressed identity, the ordered part paths, page capsule identities and before/after metadata. `archive-report.json` is the original producer report; `archive-command-records.json` and `original-process-capture.json` retain original process evidence. The collector did not rerun a source test, model, interpreter, compiler, decoder, gate, library load or native call. No JSONL line or wide integer was parsed and rewritten during the byte transfer.

## Restore

For `observations.jsonl.xz`, concatenate its eight `files/observations.jsonl.xz.part00` through `part07` objects in the exact manifest order. The other three published files are complete XZ objects. Verify each complete compressed byte count and SHA256, then decode with a standard XZ decoder. Verify the decompressed byte count and SHA256 against the original identity in the manifest. The complete reconstructed observations XZ Git identity is computed from the concatenated bytes; only its eight bounded parts were created as Git blobs.

The compressed files originally have mode 0600; their original modes and versions are recorded in the manifest. Git publication uses ordinary 100644 blob entries. Reconstructed raw files retain the original 0644 mode stated in their identities if restored to a filesystem.

## Qualification scope and historical records

This archive belongs to the current 17-control adapter/source-data cohort at `linux-kstrtobool-native-adapter-source-r3`, distinct from the historical 16-control HIA source cohort. It adds no native qualification and changes no source or execution result. The older candidate records retain their creation-time NOT_EXECUTED labels. The process record captured before the final byte transfer retains its historical transfer-PENDING label; this manifest and summary record the completed transfer. All four raw streams are closed by this archive; no original create response is missing in this cohort.
