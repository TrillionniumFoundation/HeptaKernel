# Saved caller context for the 101-object boot image

This inactive module prepares the input dictionaries required by the original boot, first-entry fault, and syscall-exit stack checkers. Its entry point is:

```python
build_checker_context(savedfiles, originalhelpers)
```

The source is 67d0195f5ec1d0e177c15fd653f1662df615352e (36291 bytes). It leaves `ACTUAL_BINDING = None`. No actual 101-object build, stack result, IRQ result or guest outcome is supplied by this source package.

## Admission and ownership

The future actual binding contains exactly seven identity slots: the original prepared builder report, object admission, whole-link binding, runtime binding, complete ELF64, complete ELF32 and complete assembly object. The identity fields are byte length, SHA256 and Git blob. Slot-to-relative-path mapping is fixed in the source. These seven immutable identities must be independently checked and bound before this module can accept image data.

`savedfiles` is a dictionary of all 167 raw run files. Each key is an exact relative path beginning with `run/`; each value has only `raw` (complete Python bytes) and `path` (the absolute local path). The parent report supplies the original identity and mode of its 166 preceding files. The module checks the exact key set, the entire file bytes, original modes, canonical paths, regular-file type and stable before/after stat fields. It re-reads every file after the pure byte checks. Two logical files cannot use the same path.

The bounds are 64 MiB for one raw file and 128 MiB for all 167 saved raw inputs. These are admission bounds on this raw run map. An enclosing task controller must separately account for its helper snapshots, any physical duplicates, disassembly, generated reports and other output. This module creates no files and claims no complete controller budget result.

All 23 original source snapshots, the original 12 process receipts, both streams of each process and the entire 24-row invocation ledger are checked against the parent and each other. The code reads these saved receipts; it does not repeat their commands. The prepared builder status is `BOOT101_ASSEMBLY_LINK_AND_WHOLE_BYTES_PREPARED`. That status precedes archive export. The context preserves the original 99-graph parent failure and does not infer later CI publication success.

## Original helpers and safe loading

The enclosing reviewed loader supplies six namespaces with their exact complete source bytes, plus the complete final output contract ac43a434237d835313715908294ef71582746431. The helper roles are:

| Role | Fixed original source | Functions called here |
|---|---|---|
| elf | 18c7dcabc9fbd29844ea570496ee3b1d55f5159e | elf |
| boot | 21dc285a6edaff200e0207a59ad6c95a097646c6 | bootstrap_prefix |
| fault | 35a6d93c82849bda95475a760e74c7bb0641c4b5 | bind_images, bind_native, section_bytes |
| exit | 4bd6b995a65e885eb4e35f6afe9570f6731bad13 | bind_original_objects |
| native | 1fc2264de14a8145bd307debf9a09318de28ac68 | admit_objects, bind_both_images |
| runtime | e3c89ed7767fbe587157c38ac169e7585f174e7d | bind_runtime |

The input envelope for a helper is `{"source": complete_source_bytes, "namespace": loaded_dictionary}`. The output contract is passed as raw bytes under `output_contract`.

This module validates all seven complete source/contract identities. **Namespace construction remains the enclosing loader's obligation.** A source hash alongside an arbitrary callable does not authenticate that callable. The module does not execute, compile, import or AST-load any supplied source.

A safe construction order is:

1. Read and hash all exact sources and the ac43 contract before source selection.
2. Load the original ELF reader using its required standard-library definitions.
3. Load the original boot definitions and constants with that ELF reader.
4. Prepare the original fault namespace with its aliases to the original boot namespace.
5. Prepare the original exit namespace with its original boot and fault aliases.
6. Prepare the reviewed standalone 1fc and e3 byte namespaces, retaining their exact profiles, constants and original definitions.
7. Call this context adapter only after its actual input binding and the exact saved map are ready.
8. Let the separately reviewed ROOT wrapper perform any decoder/Analyzer/prove activity.

For the later proof wrapper, a saved decoder must replace every relevant reference. The original boot function refers to its global `decode`; fault uses `boot_stack.decode`; exit uses `stack.decode`. If aliases were constructed by a shallow namespace copy, replacing only one dictionary entry is insufficient. Build aliases after injection or verify all three final references point to the same admitted saved-data adapter. The unchanged original decoder starts objdump and is not called here.

The original proof policy loaders and source inventories also remain active obligations of the later proof wrapper. The relation file records all complete `source_paths` and `load_policy` definitions, their 4/13/29 explicit path sets, and the additional base-lock path read through the syscall capture lock. This package does not qualify those future wrapper inputs. Original provenance-only build/test snapshots must not be mistaken for execution of a legacy builder.

## Complete byte recheck

The ac43 contract fixes all 100 original native object paths, identities and modes: the previously checked 99 graph objects followed by the preserved seed object. The new assembly object is separate. The adapter calls the original 1fc object admission and both-image binder. It compares the entire fresh result with the original saved whole-link JSON.

This repeats the reviewed ELF, symbol, typed import/export, text, metadata concatenation, assembly relocation, ELF32 transport and 136 native CALL operand checks. It does not introduce a new ELF or metadata reader. The expected inventory is 100 native objects, 101 total link objects, 112 native exports, 96 import records and 136 external HIA CALL relocations.

It then repeats the complete e3 runtime binder against the admitted local ELF paths. Every runtime field must match the original saved runtime result, except for precisely two path fields:

- `bindings.anonymous.images[0].path` is the original ELF64 output.
- `bindings.anonymous.images[1].path` is the original ELF32 output.

The original values must first match the actual saved `boot-link` unique `-o` argument and final `boot-convert` output argument, respectively. Their complete lengths and SHA256 values must match the corresponding admitted raw image. The two outputs must have the same original product directory. A comparison copy receives the two new canonical local paths; the original report bytes remain unchanged. The receipt records both exact path migrations. No other field is normalized.

Finally, original 35a6 dual-image and native-text functions, followed by the original 4bd6 raw-object binder, accept the constructed legacy dictionaries. The resulting complete object fields and every relocation target must equal the derived rows. All original raw inputs are read again at the end.

## Return fields for ROOT

The context is an in-memory dictionary. It contains raw bytes, parsed dictionaries, original namespaces and tuple ranges; it is not itself a JSON report. The `receipt` subdictionary is JSON-safe.

| Returned field | Exact meaning / consumer |
|---|---|
| executable.linked | Original identity(path) shape: canonical local ELF64 path, bytes, SHA256; no extra Git field |
| executable.image | The same identity shape for ELF32 |
| executable.executable_binding.images | Two rows with bits 64 and 32 and the identical complete 100 native rows |
| physical_binding | Complete fresh original e3 physical result, including symbols, roots, PT_LOAD and context geometry |
| ELF64_raw / ELF32_raw | Complete actual bound image bytes |
| ELF64 / ELF32 / images | Original 18c parser results, preserving symbols/sections/segments |
| symbols | Complete name-to-address map, equal to physical_binding.symbols and checked against both images |
| native_rows | All original 4bd6 row fields, including actual local raw-object path |
| native_bound_ranges | 100 disjoint native text intervals; excludes assembly |
| native_names_by_address | All 112 unique native export addresses |
| native_object_raws | Label-to-complete-original-object bytes |
| native_original_records | Original 1fc full records, metadata/types/CALL lists included |
| original_bound_objects | Original 4bd6 full byte comparison results |
| assembly_raw / assembly / assembly_sections | Complete new assembler object and its original parsed section table |
| whole_link_binding / runtime_bindings | Fresh checked results; runtime contains the explicitly recorded local paths |
| original_report / original_report_raw | Parsed original parent and its untouched complete bytes |
| original_commands | The 12 checked original process receipts by label |
| original_helper_namespaces | The loader-admitted namespaces, without calling their proof functions |
| receipt | Custody, counts, byte checks and explicit unproved boundaries |

Each native row contains `path, object_sha256, text_base, text_bytes, original_text_sha256, loaded_text_sha256, exports, relocations`. Every export address is the original object's symbol offset plus its checked linked text base. Every relocation records its original offset, exact target name and the target's linked address. No native source interpretation is used.

The existing proof entry points consume these values directly:

| Original entry | Arguments supplied from context | Selection owned by ROOT |
|---|---|---|
| 21dc prove | executable, symbols | Original boot extent and policy |
| 35a6 prove | executable, physical_binding | hia-fault-publish-v1 |
| 4bd6 prove | executable, physical_binding | hia-exit-publish-v1 and hia-callback-observe-v1 |

Those entry points are not called by this module.

## Decoder domain and handoff data

The original 32-bit bootstrap is generated only by the unchanged `bootstrap_prefix(symbols)`. Its entire image range from `_start` to `long64` must match exactly. Its CLI-led pattern has no stack accesses. Those bytes are excluded from all 64-bit disassembly requests.

The original long64 segment setup and RIP-relative initial RSP LEA are matched literally. The boot Analyzer entry is after that exact prefix. The context also checks the fixed fail-stop bytes, the unchanged 334-byte native user-entry text, its terminal at offset 260, public entry at 290, the complete original tail, the resident 160-byte frame and its exact boot LEA argument. These are byte bindings only. Reachability, one external handoff call and inability to bypass the argument remain for the unchanged Analyzer.

The output includes:

| Field | Range |
|---|---|
| fulltext_raw/base/end | Entire actual linked .text |
| suffix_raw/start/end | Complete long64 through .text end |
| original_decode_requests.boot | long64 through .text end |
| original_decode_requests.fault | fatal_status through the same .text end |
| original_decode_requests.exit | syscall_callback through the same .text end |
| bootstrap_original_bound | Exact32-bit bytes and their start/end |
| long64_initial_rsp_prefix | Exact initial 64-bit RSP bytes and next instruction address |
| boot_analyzer_entry | First modeled boot instruction after that setup |
| enter_handoff | Fixed object interval, public entry, terminal, frame and argument bytes |

Each requested tail is checked against the corresponding byte slice of the same full suffix. The ROOT saved-disassembly adapter must independently require exact raw bytes, base and measured decoder identity for each request. This module supplies no instruction map and does not parse an objdump transcript.

## Validation and remaining work

The author completed a Python syntax-only AST parse and a call-site scan of this module. It was not imported or executed, and none of its functions ran. All 15 source-audit references, totaling 1,509,706 bytes, were fully fetched and hashed. The 18c/e3 ELF reader definitions match exactly; the source relation contains complete original callable definitions and bounded prefix/decode witnesses.

The source keeps boot 65,536, fault 16,384, syscall 262,144 and IRQ 262,144 byte reservations. It supplies no replacement for the original `3 * bound + 4096` acceptance rule.

Actual 101 bytes, actual disassembly, actual stack results and actual guest results remain absent here. The prepared context cannot qualify the callback's normal return, interrupt/NMI nesting, SMP ownership or live runtime. ROOT owns the original proof calls and its additional normal-return checker; the separate guest saved-data reader owns QMP and prefix state validation. No compiler, linker, object, guest instruction, native provider, Analyzer or decoder was run to prepare this package.
