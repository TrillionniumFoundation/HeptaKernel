# Loading the exact verified scalar-analysis source

The scalar machine entries execute only a fixed, SHA256-pinned Python analysis core. They read that core once into an immutable byte buffer, verify the entry's literal digest, and pass the same bytes directly to Python's `compile` and `exec`. The core is not loaded through `import`, `importlib` or a Python bytecode-cache lookup.

This is custody of the analysis program. It does not load or execute the analyzed HIA object. The subject object remains ordinary input data for the strict ELF parser, instruction decoder and symbolic register/stack rules.

## Exact loading sequence

Each fixed entry performs these operations:

1. Derive `hia_linux_scalar_machine.py` beside the resolved entry file.
2. Read its complete source once as `bytes`.
3. Require its SHA256 to equal the literal `CORE_SHA256` in that entry.
4. Compile that verified byte buffer as Python analysis source with `flags=0`, `dont_inherit=True` and `optimize=0`.
5. Execute the resulting analysis-code object in a dedicated namespace containing the fixed core filename and a non-CLI module name.
6. Call the verified core's `main` with the fixed component name, entry path and the same immutable source buffer.

No second source read supplies execution bytes. The later source reads are custody checks: `main` requires its retained file bytes to equal the buffer that was executed, and final input readback checks the source and entry again.

The entry SHA pin is literal, not an argument, environment variable, file-supplied policy or caller callback. The core also compares the entry's complete bytes with its fixed template instantiated using the actual verified core digest. The template contains a digest placeholder in the core source; filling it in the entry avoids a self-referential hash requirement.

## Recorded identity and counter meaning

The qualified three-profile analysis core is 51,039 bytes, SHA256:

```text
a9325953ea558519cabf0bbeaca87fa2fbc097cd9c75fcf850642dbb9dd6a8e2
```

Its Git blob is `7e98daf8b3cde83c59f76d150f78b10fac9058ff`. All three fixed entries pin that exact digest. Changing the core requires new entry pins, source readbacks and newly attributed static receipts; existing receipts remain attached to their original source identities.

A successful report adds `analysis_core_loading` containing the source byte count and SHA256, `verified_buffer_matches_source_file=true`, `core_bytecode_cache_lookup=false`, and `python_analysis_source_compilations=1`.

The last field counts Python compilation of the trusted analysis source. It is separate from the report's HIA/native compiler counter. The subject's ELF bytes or decoded machine text are never supplied to Python `compile` or `exec`, and no native subject entry, guest or subject library is loaded by this mechanism.

The earlier loader refused an existing cache and disabled cache writes, then used ordinary import. That historical version is preserved in its original commits and receipts. The current loader binds the executed core bytes directly and does not depend on a cache-existence check.

## Trust and qualification boundary

Python, its standard library, the finite instruction model, hashing/file-reading environment and ordinary x86/SysV semantics remain the explicit trusted base. Avoiding the core's bytecode-cache path does not formally verify Python or attest every implementation dependency of the runtime. Standard-library loading is distinct from loading the subject object.

This change is reviewed through exact source/AST inspection and ordinary static relation checks. It does not require creating a cache, modifying a subject object or reproducing an exploit.

The receipt gates are unchanged: two independent compile receipts, each retaining two original compiler stdout streams equal to the exact pinned object; complete input inventories; fixed source/object/metadata identities; every supported path and instruction; stack/control-word conditions; saved command-stream readback; and final JSON self-readback. Unsupported behavior fails.

The third `linux-brk-preflight` profile is a separate qualification. Availability of its fixed configuration or a successful source-compilation workflow does not itself produce a machine-relation PASS; both retained inputs and the actual complete static check remain required.

## Retained measured continuation

All three actual static invocations now pass with this exact core and its three fixed entries. Data, mmap hint and brk preflight respectively cover 602/104/3, 586/100/3 and 822/139/4 text bytes/instructions/return paths. Their complete raw reports and command streams are retained under `validation/linux-scalar-machine-verified-loading-8180/`. Each report rereads 111 bound files and records zero subject entries, zero subject native-library loads, zero HIA compiler/native-linker invocations and zero guest runs.

For data and mmap, the old complete object-binding, original-text, decoded-instruction and symbolic-relation sections compare equal, including every path and memory journal. New source-loading and provenance fields are intentionally distinct. The original standalone and two-profile records remain attached to their historical source hashes; none is relabeled as a run of the new core.
