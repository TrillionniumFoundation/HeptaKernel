# Standalone GCD double-compile preparation

This packet prepares the already frozen GCD source `9836c7fd0bf6ccd48cb4071b5365da450f847d87` and ROOT's unchanged fixture/reference from source-ready `9a5c0981227fee26199d88b5a1f602c51e68ff28`. The independent source peer `c03e66d13958e161a43bf7c86f2e5476bbc7a706` is retained. No fixture or HIA algorithm was rewritten. No GCD compilation, GCC build, native invocation or guest entry has occurred.

## Exact future invocation

```text
/usr/bin/python3 -I -S -B /tmp/heptakernel-gcd-8180-01/compile_once.py
```

Working directory: `/tmp/heptakernel-gcd-8180-01`. Frozen request: `f27994c3a106aa73852d39c7b674d0170d433937`. The `compile-01` output directory must remain absent. ROOT must authorize this exact request after reviewing the packet.

The existing bitreverse double-compile method changes in only four complete contexts: HIA relative path, HIA exact blob, report schema and object output name. The complete forward/inverse relation preserves all original source, compiler, subprocess, stream, timeout and resource-limit logic. At most two calls to the original 810,457-byte qualified compiler are planned, with empty PATH and LC_ALL=C, a 120-second timeout per call, CPU120/AS2GiB/FSIZE1MiB/CORE0. The original method provides direct-child kill/wait; no added nested-process or enclosing total-wall guarantee is claimed. Any first failure, refusal or unknown-start invocation is preserved and not replayed.

## Real read-only preparation

The new isolated root contains 24 exact files: 18 fixed source/reference/provenance roles, four admission files and two preflight files. Full materialization and AST comparison returned exit 0 in chunk `128a99`; the original three compile helper definitions and five preflight helper definitions are byte-identical to their parents. The preflight itself has eight exact context replacements and otherwise retains all original admission logic.

Read-only preflight `19619b` returned exit 0. It read all 49 original qualification files and the complete original report, checked all 43 ordinary files against both original input and snapshot identities, checked the four identical compiler copies and the interpreter, and reread every physical input. All 49 paths, modes and full byte identities also match the independently preserved bitreverse preflight. There were zero compiler calls.

Before its receipt, 74 physical files occupy 16,958,529 bytes. Including the original 74,598-byte receipt gives 75 files and 17,033,127 bytes. With the unchanged 10 MiB output allowance, this is 27,518,887 bytes below the 134,217,728-byte limit. The complete qualification remains in place; it was not reconstructed or replaced. These figures are full measured physical paths and admission allowances, not a realtime disk quota.

## Actual object remains pending

Expected canonical metadata is one `gcd` export with parameters [1,1], result1, effects8, contract1, no imports or external relocations, and 352 bytes in `.hia.abi`. The complete frozen expected-metadata hex and its original ABI identity are included as data. After a separately authorized successful double compilation, the actual object must pass the existing original canonical-object reader against these exact fields. A private GCD body used in a qualified LCM object does not establish standalone GCD export qualification. GCC/native planning is separate and not authorized by this packet.

The source and reference originals, full materialization patch, full source relations and admission catalogs, original data execution receipts and whole input identities remain available by immutable Git blob. ROOT alone updates refs.
