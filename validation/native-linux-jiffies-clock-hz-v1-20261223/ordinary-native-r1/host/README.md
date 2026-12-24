# Ordinary supplied-value Clock HOST evidence

This immutable packet records the original desktop job `1a2a574abeb-d253-16e7a`, started once by the root agent from exact request `4bb5a584bee201728aac4ebfc87fd702ba11a074`. The authoritative result is exit 0 with complete 112-byte stdout and empty stderr. The original host report is PASS.

## Actual original result

The original report records 431,136 returned public calls: 53,892 original cases at offsets 0 through 7, with 107,784 calls for each of the four exports. It records one sealed subject-library load and 33,804,624 complete root-and-guard bytes compared. These counts are the original HOST report's observations; this read-only collection did not execute the subject or independently enumerate all JSONL rows.

The complete loaded text is 11,823 bytes with SHA256 `52d9a14325637b8339c28a442638eb3fecf8d1c424eeebc5802f39dbca2b9ea1`, identical to the original BUILD. All four function addresses equal the observed load base plus the original ELF export offsets. The source, library and compiler qualification remain bound to source commit `68e55768561beff385c221d11e85af73653f0fe0` and BUILD packet `b3e8fb60ef74dcaba88918136fbb8f505d6477bc`.

## Exact retained evidence

`report.json` is the original 2,210-byte report, copied without JSON reserialization. `original-command-records.json` retains the root's original start text, authoritative terminal response, all stdout/stderr and the complete original UTF-8 bytes of all 13 durable job files. Large original integer text is preserved within those strings.

`read-receipts.json` retains the connector responses, version-pinned reads and the unchanged identities of all 291 frozen original paths: 42 BUILD/artifact/job files and 249 source/snapshot/Q/host files. It also retains full fixed-version first and last 65,535-byte pages of each JSONL. These bounded pages show the first offset-0 case and the last offset-7 case; they do not constitute a whole-file row count.

The two original JSONL files remain at their recorded paths with unchanged mode 0600 and stable version tokens:

| Original file | Bytes | SHA256 |
| --- | ---: | --- |
| journal.jsonl | 128,371,568 | 7e3eec5a530d3c82f02bbab863ea86010329d941b94cd83ef2f80b0f40ad484c |
| observations.jsonl | 285,006,680 | 63ce2c168809b219a37fde5d19f9f9aa182252497c2d6072bee6128a4a2d6b8c |

Their complete raw transfer/archival publication is pending separate review. No missing bytes have been reconstructed. The recorded file-info whole-file digests and report identities agree.

## Stage boundary

All readback checks passed. This collector launched zero processes, imported no project module, and made no compiler, decoder, gate, subject, guest or privileged invocation. Saved verification has not been started by this agent and is not credited as complete. The report retains `full_linux_acceptance=HOLD`, `syscall_complete=false`, and `default_runtime_integrated=false`.
