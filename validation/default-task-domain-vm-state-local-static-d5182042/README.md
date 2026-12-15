# VM-state shape repair: actual local complete static pass

The unmodified complete VM-state builder at source `d5182042c82e1323963b9a61eefe1bea30465ede` completed with **COMPILED** locally. Its command ran from `2026-12-15T05:53:06.190806Z` to `2026-12-15T05:53:47.637363Z`, returned 0 and produced empty stderr. The new VM-state subject library was never loaded or called. No guest ran.

## Actual result

The builder retained all 183 source inputs, independently double-compiled the owner reference, paging reference and complete new graph, and used the three original native admission gates. It produced 12 subject-object compilations, three whole graph objects, 11 ABI records, four external relocations, eight exports and 3616 bytes of complete metadata. Both original provider objects equal their independently rebuilt whole references.

| Whole object | SHA256 |
| --- | --- |
| VM-state caller | `4ca74bd3aefedc88bd9df7d8db1614e518948586cf7b97ed87353cb569bf6d98` |
| Paging | `9f147417d27aea95c423f5a7d0dee07ec4af366975094993e13949d02dbcd067` |
| Owner | `7f33a01e310bb1f9134031e96f47b923c20e9998069d8ab776f65efb58e6eb40` |

The complete native report is 422445 bytes, SHA256 `b1c59dc350b8e54e2e3b863b339564abc5cdff1ebe4cff04a166f9a42beb73b4`. The complete linked library is 177016 bytes, SHA256 `b214c2ae8ce2e218c9fb1d86a7c1ac9c08392f39da3c7e81b42bd14d30bc8858`. These bytes remain unchanged; no subject instruction or provider was patched.

## Original stack policy

Every export was analyzed over its complete linked call graph. The policy remains `3 * (8 + C) + 4096 <= 65536`; the extra 8 is the external caller's return slot.

| Export | C | Required bytes | Capacity |
| --- | ---: | ---: | ---: |
| VM-state init | 20328 | 65104 | 65536 |
| VM-state check | 18312 | 59056 | 65536 |
| VM-state stage_check | 18712 | 60256 | 65536 |
| Paging init | 18552 | 59776 | 65536 |
| Paging check | 18568 | 59824 | 65536 |
| Owner init | 15800 | 51520 | 65536 |
| Owner check | 15736 | 51328 | 65536 |
| Pair owner check | 16920 | 54880 | 65536 |

The worst requirement is now 65104, leaving 432 bytes. The predecessor's original init requirement was 65584 and remains a failure in `validation/default-task-domain-vm-state-compile-a9368107/`. The source repair reduced its measured C from 20488 to 20328 without changing capacity, multiplier, reserve or original providers. Standalone stack qualification does not qualify the separate complete-image boot/fault/syscall/IRQ paths.

## Compiler and source custody

GitHub run 49471996844 remained queued when the local build began. Root downloaded the earlier successful paging-compile artifact `16845441569`: the entire ZIP is 17047422 bytes, SHA256 `0abe3ee2e6aee6694687089d1ddd8635cacaa0017d3c95064109bd9431f9161d`. All 3283 original archive members, totaling 92436318 uncompressed bytes, were read and materialized. The ZIP is preserved complete inside this delivery archive.

The original core executable has SHA256 `87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54`; the original disjoint executable has SHA256 `f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07`. Both matched their unchanged repository locks before invocation. The unchanged disjoint validator reread the retained release report, all identical compiler versions, complete compiler sources, base locks and required source identities.

The 179 original component inputs plus six VM source/build/workflow/doc files were individually checked against the complete remote Git tree `93ebb927730653ecf78d56a1fbc8865b44df3af6` at d5182042. The build used an explicit materialized snapshot; it was not a local Git checkout. It reused the original released toolchain rather than rerunning five producer bootstraps. It does not assert that the queued GitHub full workflow passed. The subsequent behavior workflow must still perform its own five complete producer rebuilds and same-HEAD static qualification before any VM subject load.

An earlier extraction attempt stopped with ENOSPC before any compiler or native call. Only that incomplete, reproducible expansion was removed. The original ZIP, all source files and prior model evidence were retained. A separate temporary directory supplied enough space for the successful complete materialization and build.

## Complete delivery

`parts/index.json` contains the ordered 14 parts of `local-static-complete.tar.xz`: 7058136 bytes, SHA256 `af3dc93dc54e6da9b80df9f58a02599c2985f8abbdd968326e4d690faec182dc`. The archive contains 811 payload files totaling 36303547 bytes plus its complete manifest. These include the complete original toolchain ZIP, all new native outputs and nested reference outputs, exact source snapshot, command, stdout, stderr and source materialization record.

Every archive payload was reread and compared with its complete original bytes and file mode. All ordered parts were reread and compared byte-for-byte with the full archive. `complete-manifest.json.gz` preserves every payload path and full identity. Primary report, stack, command and custody records are also provided directly.

Root separately reread all 620 output files listed by the native report, totaling 14553095 bytes, all original source inputs, all recorded tools and both compiler executables. Data packaging and replay added no compiler, native, subject or guest call.

The original native gate's own fixed library loader remains part of compilation. Zero VM subject loads does not mean that the entire process used zero native libraries. The gate retains object capacity 24 and ABI-record capacity 1024; these two capacities are distinct.

Ordinary behavior, actual physical ownership, page activation, whole-image qualification and full Linux acceptance remain pending. Full Linux acceptance is **HOLD**.
