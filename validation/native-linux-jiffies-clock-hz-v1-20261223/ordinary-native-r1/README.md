# Ordinary native qualification: supplied-value jiffies/clock conversions

The original ordinary BUILD, HOST and SAVED stages completed successfully for four frozen exports. HOST returned **431,136** calls, and the original SAVED verifier rechecked **431,136** calls with **zero new compiler, decoder, library-load or subject-call events**. Root launched each original stage once; this agent only collected and checked original evidence.

This is an isolated ordinary supplied-value qualification. It does not read a hardware clock, implement time advancement, complete a syscall surface, or integrate a default kernel/runtime. The original full-Linux gate remains **HOLD**.

## Recorded stages

| Stage | Original job | Exit | Full stdout / stderr |
| --- | --- | ---: | ---: |
| PREPARED | 1a2a5470ef3-d253-16a8a | 0 | 294 / 0 B |
| COMPILED | 1a2a5588624-d253-16c43 | 0 | 108 / 0 B |
| Two temporary directories | 1a2a5692d93-d253-16daa | 0 | 1,307 / 0 B |
| HOST | 1a2a574abeb-d253-16e7a | 0 | 112 / 0 B |
| SAVED_READBACK | 1a2a57c2287-d253-16f3a | 0 | 113 / 0 B |

The source is fixed to commit `68e55768561beff385c221d11e85af73653f0fe0`. Preparation measured 116 native source inputs, 52 parsed Python modules and nine original qualified tool files. The private runner `3a92f4112a2ae725ddbc33672702a2ad612f4efb` adds only four component/data/offset registration fragments to the recorded shared parent. Its complete inverse is retained as data. The original source26 and adapter16 qualifications were not rerun by this campaign.

## Exact original machine result

The original BUILD performed two deterministic Disjoint subject compilations, one Core gate compilation, one unchanged ordinary gate invocation and one objdump launch. It loaded no subject library and made no subject call. Original gate-library/process-image transfer activity is recorded separately and is not described as zero total loading.

The subject object contains 14,088 bytes and the shared object 22,896 bytes. Their complete 11,823-byte text is equal, with SHA256 `52d9a14325637b8339c28a442638eb3fecf8d1c424eeebc5802f39dbca2b9ea1`. Their complete 1,312-byte metadata contains four exact export records, no imports and no call relocations. No undefined symbols are present. Every export has a complete body bound of 6,696 bytes, giving **24,208 required stack bytes** under the unchanged rule `3 * (body + 8) + 4096 <= 65536`.

HOST used 53,892 original cases at offsets 0 through 7. Each export returned 107,784 calls. One sealed subject-library load was observed, all four addresses equal the original load base plus exact ELF export offsets, and 33,804,624 complete root-and-guard bytes were compared. SAVED used the original 8 GiB request and validated the retained records without a new subject load or call. All 291 frozen BUILD/source/snapshot/Q/host identities remained equal after HOST, and those plus all three original HOST files remained equal after SAVED.

## Raw evidence and publication boundary

The row map binds original preparation, build, host and saved reports; all original command records and authoritative streams; complete original binary bytes; complete decoder output; exact requests; original private source and its inverse; and all version-pinned readback receipts. Original report JSON and durable command text are retained byte-for-byte. Original nanosecond/version strings and large MCP integer text have not been replaced by parsed numeric projections.

The complete HOST JSONL files remain at their original recorded paths:

| File | Bytes | SHA256 |
| --- | ---: | --- |
| journal.jsonl | 128,371,568 | 7e3eec5a530d3c82f02bbab863ea86010329d941b94cd83ef2f80b0f40ad484c |
| observations.jsonl | 285,006,680 | 63ce2c168809b219a37fde5d19f9f9aa182252497c2d6072bee6128a4a2d6b8c |

Both have stable original mode 0600 and fixed version tokens. Their whole-file digests match the original report before and after SAVED. Complete first and last 65,535-byte pages are retained, while the **413,378,248-byte full raw transfer/archive remains pending**. Bounded edge pages are not represented as an independent full-row enumeration. The SAVED result is the original verifier's complete readback result; this collector executed no project verifier.

Historical stage README files and packets keep their original pending-stage wording. This document and qualification.json describe the actual final stage. Git storage mode for evidence is regular data; original full POSIX modes remain in authoritative identities. Root alone decides publication and changes main. No shared machine helper, stack limit, compiler policy, guest, privileged or default-runtime path was changed by this collector.
