# Inactive brk mlock analysis graph: 96 original objects

The reviewed adapter `c490ff44ac3b597cdc7c50505bc92aeeba228325` completed one invocation of the fixed original GNU linker. The resulting analysis image contains 96 objects, 107 unique exports, 93 typed import records and 130 external direct CALL relocations. The original linker stdout and stderr are both empty and its saved command returned zero. This batch performs no new compiler, prelink, emitted-subject, provider, library or guest execution.

The raw 382,306-byte report is Git blob `9e1dcc93f5f396a8a9dec3144058132987bd8074`. The complete image is 2,570,128 bytes, Git blob `2c3ef2b9698541d911b101fbf70375021470ad4a`, SHA256 `bdcb3cbe6d3a70b6ef2ada494339e7909e4a52d576b17c5549ec383333625e4c`. Its complete `.text` is 2,489,227 bytes, SHA256 `b2ee13c58af639c6a86d126732479121199ac174f10278b0ff84cac5e9e103f5`.

## Exact composition

The graph preserves 93 objects from the prior 94-object analysis graph. It retires only `brk-data-vm-frame`, retaining that object's original bytes as an input snapshot, and adds these three original compiler outputs:

| Object | Bytes | Original Git blob |
| --- | ---: | --- |
| `brk-mlock-vm-frame` | 200,440 | `8266b3a44dd08f951439cd946f173add61cf01cd` |
| `brk-mlock-admission` | 29,192 | `f26060c7d55175f8a62b058f0108c8ca0849ddf9` |
| `linux-may-expand-vm` | 4,448 | `8045167630280be8937181c37ae669a9b28f1a77` |

The new VM object preserves its predecessor's eleven imported signatures and nineteen external CALL sites and adds the separate `native_disk_init_brk_mlock_syscall` export. The two ordinary components are closed, with no imports. Adding their objects does not activate a runtime path or make callers use their policy decisions. The existing active route and assembly caller are not changed or bound by this analysis image.

## Independent actual-output review

The independent reviewer read 223 complete file paths. It checked the raw report's 106 original inputs, all ten input snapshots and the complete output directory: 109 artifacts plus the original report. It reconstructed every actual object's ELF symbols, metadata and relocations independently, without importing or executing the adapter or its extracted readers.

For every object, the reviewer derives a single placement from all of its public export offsets. It recomputes each of the 130 signed CALL displacements and compares the complete linked text against the original bytes after changing only those declared four-byte operands. It also binds the complete concatenation of each ABI section: `.hia.abi` 47,872 bytes, `.hia.aabi` 672 bytes, `.hia.uabi` 6,752 bytes and `.hia.vabi` 5,792 bytes. Both linked symbol tables contain the same 107 expected public functions with exact sizes and locations. Every typed import is resolved, and original terminal-provider bytes remain identical.

The image is ET_DYN with entry zero, file mode 0600 and a nonexecutable GNU stack. Static parsing found no undefined or weak named symbols, unresolved relocations, needed libraries, interpreter segment or dynamic initializer/finalizer hooks. The image still contains ordinary ELF dynamic bookkeeping; it has never been loaded. The 704 bytes of linker alignment padding are retained and accounted for, without an instruction-semantics claim.

The independent raw review is `6d857114f35d187bce1ac84c53fb9787ed4d31fb`. The preceding source/input review `e08cf637fb10658b0ae02674aca002709197e07d` remains separately preserved as an execution-before review, not retrospectively relabeled as an image result.

## Evidence and scope

`validation/brk-mlock-analysis-8180/` preserves the original report and linker streams, the independent review and its data-only method, the prelink source review and source delta, and an additive delivery manifest. The unchanged byte exporter `dad6b2f6aeaec08e036bd6cce91b9d864d4fa1d7` archives all selected raw files in a deterministic, deduplicated tar/gzip. Its 384-KiB transport chunks are base64 text. The archive manifest maps every logical original path to a content member and records the complete archive identity. Original JSON is copied as bytes and is not parsed and rewritten for transport.

This qualification establishes a particular static object graph and linked byte image. It does not establish an assembly entry binding, full integrated stack bound, current-task or MM authority, successful physical transactions, normal user return, runtime activation or full Linux compatibility. Full-system acceptance remains **HOLD**. Separate component stack analysis, if completed later, has its own source and evidence attribution.
