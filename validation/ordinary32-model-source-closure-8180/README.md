# Ordinary32 original model source closure

Status: **READ_ONLY_SOURCE_CLOSURE_PLAN**. This packet identifies the project source and symbol closure for the eight requested roles. It is source and metadata evidence. No Python AST was parsed or compiled, no original module was imported, and no model, case generator, callback or native subject was invoked.

`dependency-plan.json` is the machine-readable handoff. Its 22 complete source files total 349,033 bytes at commit `3f4024980173fd9954dcd7e027000ceb360eccb1`, tree `08317650b19d1f19c0c029886e2dfd5d5a8eb323`. Each original file has an exact byte count, SHA-256, Git blob identity and mode 100644. The selected nodes comprise 63 top-level functions, 9 classes and 43 complete assignment target groups. The plan includes 42 cross-module bindings, with 76 target attributes checked against the dependency graph.

## Ownership and interface

The implementation owner builds `tools/bind_ordinary32_models.py` and independently validates actual AST shape. This packet does not implement that binder. A context-managed binder may expose the eight roles, a receipt and an input re-verification operation. Parent ROOT owns all Git refs and any qualification CI. This packet did not activate a workflow or change a branch ref.

| Requested role | Public symbols | Principal project dependency |
| --- | --- | --- |
| host | imported_model, canonical, namespace, words | seek_model.Model; open_model words/namespace |
| raw | RAW_ORDER, SAVED_ORDER, SEEDS | three complete literal/data assignments |
| model_api | model_result | its own Model, expected_open, model_range |
| sequence | sequence | authored constant case sequence |
| qualify_process | qualify_process | host, raw, model_api facades |
| qualify_frame_fstat | qualify_frame_fstat | host and raw facades |
| qualify_frame_path_stat | qualify_frame_path_stat | host/raw plus selected pathname expectation helpers |
| qualify_frame_newfstatat | qualify_frame_newfstatat | selected component expectations/cases and fixed source oracle |

## Inheritance and namespaces

The main chain is `open_model.Model -> pio_model.Model -> seek_model.Model -> truncate_model.Model -> replace_model.Model -> otrunc_model.Model`, where each later class inherits the preceding class. `host.Model` binds to the seek class. `model_api.Model` inherits the O_TRUNC class and assigns `dupfd = DuplicateModel.dupfd`; that separate duplicate class inherits the seek class. Preserve these distinct identities despite their shared `Model` spelling.

Use one private module namespace per source role and the listed topological binding order. Preserve each original class node and its zero-argument `super()` class cell. Functions retain their original private namespace. A single global dictionary can silently rebind `Model`, `U64`, `canonical` or `words` and is not equivalent.

Select exact direct top-level AST nodes after verifying the complete source. Retain source order, decorators, defaults, annotations and whole tuple assignments. Some tuples include harmless sibling constants not individually required downstream; the complete original assignment is intentional. Preserve future-annotations compiler behavior where declared. Arbitrary imports and top-level setup statements are excluded.

The component's `Case` class retains `@dataclass(frozen=True)` and future annotations. Its `__module__` must identify a distinct registered private namespace during class creation so dataclass annotation lookup works. Registering that namespace does not authorize executing the original test module. The binder must remove only namespaces it owns on context exit.

## Fixed oracle and capability boundary

`qualify_frame_newfstatat._oracle_binding` reads the complete file named by `component.__file__`, computes SHA-256 and compares `ORACLE_SHA256`. That one fixed file is `tests/test_x86_vfs_newfstatat.py`, blob `09558b664d4076c8f7267a81b71b581d37d0e3a3`, 41,429 bytes, SHA-256 `93bcc78bf639634df974cfcab967278a5d09c95c98371f9e5cf7c42290d9a545`. There is no separate oracle JSON file. An extracted fragment or generated module file cannot replace those full bytes. The owning binder must verify its canonical regular-file input and retain complete pre/post identities; the original Path call alone is not a filesystem boundary.

The only selected `C` use is `open_model.signed`: `C.c_int64(x).value`. Bind a pure scalar conversion capability. The 22-source closure does not need `c_uint64`, ctypes loading, memory addresses, pointers or native calls. Other listed standard-library capabilities operate on Python data: struct packing/unpacking, copy.deepcopy on these known model classes, Counter, dataclass, fixed-seed Random, itertools.product and hashing. The component's DIRTY assignment computes a bounded 4096-byte value.

Four qualifiers accept `execute` and `captured` callbacks. They are data-only only when the owner supplies recording and pure-capture implementations. Their original signatures permit an externally supplied executor, so do not describe the entire function as unconditionally side-effect-free. The model-data driver must pass no native executor. This packet did not invoke those functions.

Assertions remain enabled. The original top-level optimization guards are excluded from AST selection, so the new harness must enforce its own no-optimization requirement. Component cases retain their authored fixed seed; frame qualifiers receive a seed-controlled RNG from their owner.

## Excluded closure

The pathname model's `Case`, `request`, `fixture` and `cases` are unnecessary: the frame pathname helper uses its own fixtures and calls only the selected path expectation, catalog, word-update and signed helpers. Therefore `tests/test_x86_vfs_scalar_syscalls.py` is outside the final closure, even though it was read during exploration.

In the newfstatat source, exclude the entire alias assignment `sha, identity, write_json, invoke = prior...`. Select only the three explicitly listed pure alias groups. Raw syscall support contributes only RAW_ORDER, SAVED_ORDER and SEEDS, not its BASE/U64 alias or initial request. Do not import old compiler, bootstrap, native-loading, ELF, provider-building or standalone CLI paths. Exact allowlists in the plan define the boundary.

## Verification actually performed

`metadata-checks.json` retains 247 passing JavaScript checks: 22 whole-source identities, 22 immutable-tree joins, 63 unique textual function declarations, 9 unique textual class declarations, 43 unique assignment groups, 76 available dependency attributes, 8 role export sets and 4 oracle/dataclass text relations. It records actual inputs and results. These are metadata and lexical checks, not Python AST parsing or runtime qualification.

The semantic closure was reviewed from the complete original sources. The implementation owner still must validate real AST shapes, selected capabilities, module registration/cleanup and bounded data-only generation. No expected case-count, model hash, Python parse success or kernel acceptance is inferred from this source review. Runtime qualification remains false and full Linux acceptance remains HOLD.
