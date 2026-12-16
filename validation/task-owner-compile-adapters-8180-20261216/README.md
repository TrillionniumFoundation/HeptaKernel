# Task-owner and guard compile-only adapter source

This delivery adds two fixed analysis tools. It contains source and static-tool review evidence only. The source author did not run either checker, compiler, linker, source interpreter, subject entry, library, provider, prelink entry or guest. Parent-run compile-only receipts are separate evidence and are not replaced by this source review.

| Component | Frozen original HIA | Parameters | Effects | Complete HIALVW01 metadata |
| --- | --- | --- | --- | --- |
| Owner preflight | `5594894c1e37ddae5c0b8bfe52c1730364e10817` | `[6,6,6]`, six machine words | 10 | Part of one 992-byte, three-record object |
| Owner publish | Same original source | `[6,6,7]`, six machine words | 14 | Second record |
| Owner retire | Same original source | `[6,6,7]`, six machine words | 14 | Third record |
| Owner guard | `f2f90698ce13311347c4d02f1e67b9ffc486f8bf` | `[6,1,1,1]`, five machine words | 10 | One 352-byte record |

Type 6 denotes readbuf, type 7 mutbuf and type 1 u64. Every result is u32, metadata type 3. The three owner exports remain in their one original 29,656-byte source; the guard remains its original 8,253-byte source. All source bytes, authoring inputs, ABI files, static derivations, documents and compiler/profile locks are fixed by the adapters. The owner adapter reads 26 source files including itself; the guard reads 17. Both require the complete original 43-file views-compiler directory.

The owner ABI also describes `native_disk_init_task_owner_start`. Its separate disjoint-profile source is retained as an input identity, but is not compiled or linked by either tool. Its context-start provider is also never entered. The conditional owner-publication preconditions, actual owner storage, current-task authority, MM authority, actual call-site integration and architectural return remain outside compile-only qualification.

The unchanged `42d654f749dea80cf8b0516838dc45495df65a36` views utility core and `038dbfc4f29edbac9016a25a4f3d798b3ed589d7` scalar utility supply their original pure ELF, hashing and custody functions. They are loaded from the same verified source bytes; cached project Python modules are not imported. No false single-export/all-view descriptor is constructed. The adapters instead bind their own exact export records, full canonical ELF structure and complete original text.

Each future successful invocation is limited to two calls to the original 810,457-byte views compiler with an empty PATH, followed by one fixed static-link command. The compiler SHA256 remains `58c29b2e61579f436b1231e89a1eb81b5cfa1fcf6036938f7fdb74e37781a3c4`. The static link has zero entry address and binds all original text, all ABI bytes and every public symbol in both symbol tables. No produced object or ELF is loaded or called. The original compiler bootstrap and its historical gates are read as evidence and never re-executed.

Both command lines use `python3 -I -S -B`, `--views-compiler-dir DIR` and `--output FRESH`. The fixed report schemas are `heptakernel.disk-init-task-owner-compile.v1` and `heptakernel.disk-init-task-owner-guard-compile.v1`. Output must be separate from the source root and compiler directory. A successful run rereads all original inputs, their saved snapshots, all three command streams, both complete compiler outputs, the original object, static ELF and complete artifact directory. Final receipt bytes and identity are verified inside the protected success path. Failure handling removes an unverified PASS receipt before secondary inventory work.

`static-self-review.json` records raw source/JSON/AST checks and their exact input identities. The accompanying review script never imports or calls either checker. Its PASS is a source-review result, not a native compilation result. All blobs in this source manifest were created without moving a Git reference and fully read back before handoff.

## Preserved preflight correction

The first owner adapter counted only named typed values (509) and omitted the one `_ = buffer.store(...)` unit discard while comparing against the unchanged 510-instruction ABI count. Parent pure preflight rejected it before any compiler or linker call. The fixed adapter changes only that counting regular expression to include the unit discard. Original HIA, ABI, lock, compiler and guard adapter bytes are unchanged. The original adapter and source-review records remain in this delivery under `history`; `source-count-fix.json` binds the exact one-line replacement. The revised review independently checks each literal source-count predicate.
