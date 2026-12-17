# Batch original compiler CI: complete artifact recovery

This package records a data-only recovery of the already completed GitHub Actions run **50023838996**, job **154203837109**, at source commit **338477fc6dddab2714396a869eb271d0b7d91111**. The original job succeeded. Recovery did not repeat its observer, restorer, either compiler invocation, source model, saved-data reviewer, emitted object, linker, prelink entry, provider, library, or guest.

## What was actually recovered

The original uploaded ZIP has **58,042,727 bytes**, SHA256 **9b42b7154fa1130dcdfc5994aa01db6d9a9d55fd1d1bb6e7eb822b7e9a7ae8c6**. It was downloaded into a fresh task directory, reread completely, and checked against the artifact API identity supplied by root. Every one of its **304 regular members**, totaling **87,858,319 uncompressed bytes**, was read to EOF with its ZIP CRC, complete SHA256 and Git blob identity computed. No archived code was executed.

The original outer archive and all three nested archives were decompressed only as data, checked through their full gzip CRC and ISIZE, and compared member by member with their original manifests. Names, complete bytes, modes and disjoint path mappings were verified.

| Original archive | Regular members | Sum of original member bytes | Compressed bytes |
| --- | ---: | ---: | ---: |
| Outer artifact packet | 86 | 25,944,898 | 19,328,209 |
| Original observer outputs | 66 | 6,807,632 | 1,509,909 |
| Restored original toolchain data | 49 | 9,995,979 | 1,901,519 |
| Retained prior source-model data | 22 | 4,298,005 | 1,031,829 |

Replacing the six nested archive/manifest container files with their original contents gives **217 logical original files**, totaling **42,565,958 bytes**. These equal the unchanged parent's 216-file inventory plus the parent's original report. The recovered inventory also matches all 103 original observer input identities, all 19 original restorer input identities, all 43 files of the original ordinary toolchain, and all 70 source input identities in the pre-execution frozen catalogue. Those 70 source files total **21,317,403 bytes**.

The hidden workflow is absent as a separate uploaded ZIP file. Its complete original bytes and mode remain in the original outer tar. The recovery reads and preserves that member; this does not leave a source-input gap.

## Original compiler result

The original observer records exactly two invocations of the fixed ordinary compiler with SHA256 **58c29b2e61579f436b1231e89a1eb81b5cfa1fcf6036938f7fdb74e37781a3c4**, each with an empty PATH and the existing 120-second timeout. Both exited zero. Their recorded durations are 0.016003 and 0.015822 seconds. Both complete stdout streams equal the same original object; both stderr streams are empty.

| Original bytes | Bytes | SHA256 |
| --- | ---: | --- |
| Object and each original compiler stdout | 6,992 | 90f6e2a90f3bfefc449f5ff114d31c3b9ce1a8e4523b3f19a78004de89662a48 |
| Complete .text | 5,866 | 8ba9704fcef96df280f84e297965caca0a5b2b0c208b969f518f1445f54a6d5b |
| Complete HIALVW01 metadata | 352 | 994ac483333f93640dc898695ad8e56a7788fb149277bc8fd94e084c4bd6aab5 |

Independent byte-table checks covered the complete ELF header, eight sections, all string and symbol table bytes, canonical padding, complete metadata and complete text identity. The single export is native_linux_vm_committed_as_batch_snapshot, with readbuf/mutbuf parameter codes [6, 7], u32 result, effects 14 and contract 1. There are no external relocation records. The function symbol spans 81 bytes from text offset 5,785. No instruction or exported function was called.

The two original child invocations of the CI collector—data restoration and the compiler observer—retain their exact start, result, stdout and stderr records. Their process start counts remain one each. The parent report, observer report, restoration report and transport descriptor are the original bytes, without JSON reserialization.

## Time-specific reports and custody

The original parent still says LOCAL_COMPILER_CHECKS_PASS and remote_artifact_custody_complete false. This was its status before external artifact recovery; it is kept unchanged. The new independent custody report records the subsequent full ZIP and nested-archive readback. It does not retroactively rewrite a CI receipt.

The full ZIP remains available as the original cloud artifact file **file_0000000036e882128bab682c5e29b91f** and at the verified host path **ai395:/var/tmp/heptakernel-batch-compile-recovery-50023838996-01/original.zip**. The package does not claim that the entire ZIP or every compressed archive binary was uploaded as a Git blob.

The original 6,992-byte object was actually created as binary Git blob **04afd0aac9c3b387a27f1610b03d9fccdfde1626**. The GitHub text reader rejects binary UTF-8 decoding, so the package additionally preserves canonical base64 plus a newline, fully fetched from Git and decoded to the exact original bytes. The same original binary Git blob is used for the object and both identical stdout paths. This is an explicit transport check, not a claim that a direct text fetch of the binary succeeded.

## Recovery method and retained history

The two generic Python readers use only standard-library data operations: bounded download, hashing, ZIP CRC reads, gzip decompression, tar table parsing and exact byte/mode comparisons. The URL was passed on stdin and is absent from saved source, public specifications, logs and reports. The only changes from the previously used generic readers were an explicit original-CI conclusion from the data specification and acceptance of the batch label for the existing three-group data layout. Their complete inverse relation is saved.

The original process launch, terminal status and stdout/stderr bytes are included for both recovery processes. Each reports a single successful run; no retry of either recovery process occurred. A preflight capacity read was also successful. An initial process request using a relative executable was rejected before launch; a corrected absolute executable was used for the data-only capacity read. Intermittent SSH read-channel failures did not repeat a process or change an artifact.

The supplemental JavaScript reviewer only compares fixed saved inventories and ELF byte tables. Its initial local expected-name offset was record+160; the original canonical metadata source establishes 5*8 + 16*8 = record+168. The one-literal correction, original failed check and successful 1,397-check result are separately preserved. A first supplemental catalogue comparison addressed identity fields at the row top level and stopped; the actual nested identity structure was then read and all 70 identities matched. Neither data-check correction modified an original object or receipt.

## Qualification boundary

This closes complete byte custody of this successful two-compiler batch run. It does not establish runtime activation, live per-CPU or SMP behavior, atomicity, actual memory accounting, native execution of the emitted batch function, privileged returns, a complete caller stack budget, or full Linux acceptance. The latter remains HOLD.

All original archive limits stay unchanged: 96 regular files per archive group, 64 MiB per member, 128 MiB archive bound, and 24 MiB encoded log cap. Recovery introduces zero compiler, model, saved-reviewer, linker or subject calls.
