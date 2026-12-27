# Actual-image startup bindings for fault-controls runtime102

Eight original startup control cohorts now run against the admitted
fault-controls runtime102 image. Their complete 370 refusal cases are retained:

| Original target | Refusal cases |
| --- | ---: |
| `test-disk-init-memory-admit-binding` | 32 |
| `test-disk-init-memory-start-binding` | 7 |
| `test-disk-init-exec-start-binding` | 53 |
| `test-disk-init-stack-start-binding` | 39 |
| `test-disk-init-context-start-binding` | 44 |
| `test-disk-init-pages-start-binding` | 62 |
| `test-disk-init-anon-start-binding` | 71 |
| `test-disk-init-paging-start-binding` | 62 |
| Total | 370 |

The selected image is the 2,519,212-byte ELF with SHA-256
`11bcfd4b7e908ce15a429b989cee1015092aed7ed351976cc4da4a9be83399ee`.
Its original build report remains at SHA-256
`8bec5cefee810a03fb96619c7c43de76366b5c72c32eed1b5c5faba357102c5e`.
This selection does not refer to the separate wait4/no-child runtime102
candidate or another graph with the same object count.

## Source and image admission

The adapter first executes the existing whole-candidate selection. It binds
all 102 image objects, both ELF forms, caller relocations, physical layout,
stack evidence and the original 101-object component graph. Each startup
observer is pinned by its complete source SHA-256. The current checkout must
contain those same original files. Each original Make recipe must still select
the expected observer.

`tools/disk_init_fault_controls_startup_binding_support.py` derives each new
observer through a closed set of exact, single-occurrence replacements. The
complete inverse must reproduce the original source. The control catalogs,
assertions and mutation bodies are retained. The changes select an explicitly
labelled startup observer view, bind the original source root, distinguish
the 102-object image from the preserved 101-object component proofs, and give
derived reports their own schemas. Original files, runtime reports and verifier
functions remain retained inputs.

The observer view has its own schema. Its `native` field identifies the unchanged
101-object component graph; its image, physical transport, complete caller
bindings and stack proof identify the independently admitted 102-object image.
Those two identities are checked separately before any cohort starts.

## Complete retained execution and independent replay

The producer freezes its input files, writes every derived observer, executes
all eight derived mains, retains their complete mutation outputs and checks
unchanged source identities again at the end. The final report records 370
static refusals. It explicitly records zero native calls, guest boots and
compiler executions, and `original_consumer_mains_executed: false`.

A separate process can replay the saved report. It readmits the same candidate,
verifies every source snapshot and complete retained artifact, and reruns all
370 static controls into a fresh directory. It compares every regenerated
mutation and the complete observer result. Only the fresh output-directory
prefix in structured JSON is normalized. A receipt pointing to a mutated JSON
file is matched only after that file's complete normalized content agrees.
Binary objects and ELF copies are compared byte for byte. Missing or extra
files fail replay. The original output corpus is checked again afterward.

The host tests cover reversible source derivation, changed-source refusal,
complete mutation and report comparisons, missing or additional artifacts,
and strict output-path normalization. These tests add no native execution
credit. The full Linux acceptance state remains `HOLD`; completing these eight
workflow targets does not promote a default image or close the Linux-wide
memory, process or platform obligations.

## Reproduction

The versioned Make fragment is intentionally explicit so an operator selects
the exact qualified build report:

```sh
make -f Makefile -f tools/disk_init_fault_controls_startup_bindings.mk \
  test-disk-init-fault-controls-startup-source

make -f Makefile -f tools/disk_init_fault_controls_startup_bindings.mk \
  test-disk-init-fault-controls-startup-bindings \
  DISK_INIT_FAULT_CONTROLS_REPORT=/absolute/path/to/original/build/report.json \
  DISK_INIT_FAULT_CONTROLS_STARTUP_OUTPUT=/new/output/directory

make -f Makefile -f tools/disk_init_fault_controls_startup_bindings.mk \
  verify-disk-init-fault-controls-startup-bindings \
  DISK_INIT_FAULT_CONTROLS_STARTUP_REPORT=/absolute/path/to/output/report.json
```

The original build closure and retained paths must be present for readback.
Python assertions must be enabled. The replay creates and removes only its
own temporary output directory alongside the selected retained output.
