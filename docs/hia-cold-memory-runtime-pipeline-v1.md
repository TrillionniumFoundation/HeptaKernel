# Cold HIA paging and memory-publication runtime qualification

The versioned entry `tools/qualify_hia_cold_memory_runtime_v1.py` connects the
existing production build to both cold-state migrations and their complete
guest campaigns. It uses the explicit 102-object ancestor as input, qualifies
the paging initializer and composes runtime103, then qualifies the memory
success-publication wrapper and composes runtime104. Each candidate runs its
own complete 24-case PC/Q35 matrix and independent saved-data aggregation.

The entry leaves the default Makefile selection unchanged. A successful build
or component test cannot promote a candidate: the pipeline reports PASS only
after both the original guest producer and original semantic reader accept all
24 distinct cases for every selected candidate. Full Linux acceptance remains
HOLD. The runner is host orchestration; all target code comes from the existing
HIA components and the original, explicitly recorded boot transport.

## Reproduction

First build the explicit legacy ancestor and restore its pinned emulator:

```sh
LC_ALL=C LANG=C make production-kernel PYTHON=/usr/bin/python3 HIA_PRODUCTION_OUTPUT=/absolute/baseline
/usr/bin/python3 -I -S -B tools/restore_hia_qualified_qemu_v1.py \
  --output /absolute/qualified-qemu
```

Use fresh output directories outside the checkout:

```sh
make -f tools/hia_cold_memory_runtime_v1.mk test-cold-memory-pipeline
make -f tools/hia_cold_memory_runtime_v1.mk qualify-cold-memory-runtime \
  COLD_MEMORY_BASELINE=/absolute/baseline/report.json \
  COLD_MEMORY_TOOLCHAINS=/absolute/baseline/toolchains/report.json \
  COLD_MEMORY_QEMU=/absolute/qualified-qemu/runtime/run-qemu \
  COLD_MEMORY_QEMU_BINARY=/absolute/qualified-qemu/runtime/usr/bin/qemu-system-x86_64 \
  COLD_MEMORY_OUTPUT=/absolute/cold-memory
make -f tools/hia_cold_memory_runtime_v1.mk verify-cold-memory-runtime \
  COLD_MEMORY_OUTPUT=/absolute/cold-memory \
  COLD_MEMORY_VERIFICATION=/absolute/cold-memory-replay
```

`COLD_MEMORY_TARGET=paging` stops after the fully qualified 103-object matrix.
The default `memory` selection runs both matrices. It performs 48 fresh guest
executions only if both complete campaigns actually succeed. The wrapper reads
the actual original reports for syscall counts and candidate image identities.

Completed native component campaigns can be reused by supplying the component
report and its saved replay together. For paging use
`COLD_MEMORY_PAGING_COMPONENT` and `COLD_MEMORY_PAGING_REPLAY`; for the memory
wrapper use `COLD_MEMORY_COMMIT_COMPONENT` and `COLD_MEMORY_COMMIT_REPLAY`.
The original composer still performs complete component replay and input
verification. Adoption skips the component producer and its redundant replay
stage, and the pipeline records the component as adopted. Original reports and
their source/artifact directories must remain intact at their recorded paths.

## Preserved gates and evidence

Every stage runs the original CLI in a separate process. This preserves the
standalone component's loaded-source inventory and keeps its execution-denying
saved-data audit hook separate from compilers, linkers and guest producers.
The memory-wrapper producer selects the five-object `memory_admit_report`
bound by runtime101, rather than substituting a whole-runtime report.

The new orchestration retains exact argument arrays, source/script hashes,
working directory, selected temporary directory, stage timeout, process exit,
stdout, stderr and cleanup outcome. It uses the existing process-group helper
and never kills unrelated sessions. A failing stage stops the sequence and
preserves its partial output; a retry requires a fresh directory.

Every pipeline child receives `LC_ALL=C` and `LANG=C`; these overrides are
recorded alongside its temporary directory. The original assembly gates expect
the English GNU `objdump` file header. A localized host can otherwise produce a
different header and fail that unchanged gate. The baseline command above and
the workflow use the same locale, and the workflow records it in its context.

Both actual ELF images pass the original binding controls and four unchanged
stack proofs before guest execution. Synthetic data controls retain their
separate model scope. The original guest observers read actual captured
buffers. The final readback checks the recorded pipeline and invokes each
original semantic aggregator again in a fresh verification directory; it adds
zero new HIA compiler calls, subject calls or guest executions.

Driver unit tests cover full versus filtered matrices, component adoption,
duplicate JSON keys, changed images, missing/duplicate captured cases, stage
failure diagnostics, exact argv and fresh-output rules. Their fixtures never
stand in for native or guest qualification. The workflow records the hosted
result separately; adding the workflow does not establish that it has passed.
An actual child-process regression also checks that the C locale is applied and
recorded even when the parent environment requests a localized GNU tool output.

## Existing implementation contracts

- [Default runtime104 entry](production-kernel-entry-v2.md)
- [Explicit runtime102 ancestor entry](production-kernel-entry-v1.md)
- [Cold paging configuration and runtime103](native-disk-init-paging-config-runtime-v1.md)
- [Cold memory success publication and runtime104](native-disk-init-memory-commit-runtime-v1.md)

The [retained complete qualification](../validation/native-disk-init-memory-commit-runtime-v1-20261230/qualified-full24-with-pipeline-replay-r1/README.md)
contains both original matrices and their saved semantic readback. Default
adoption binds the same runtime104 image through a fresh current-entry receipt;
it does not rerun or relabel the retained 48 boots. HIA target purity, generalized
process lifetimes, SMP, platform coverage and whole-Linux acceptance remain
separate obligations.

## Deep verification process deadlines

Baseline verification, runtime103/104 composition, complete guest production
and saved aggregation each receive a recorded 7,200-second outer deadline.
Native component, static binding and saved component-reader deadlines retain
their existing values. Original per-guest watchdogs, complete case matrices,
semantic validators and stack limits are unchanged. A deadline failure remains
failed with its logs; retry uses a fresh directory and retained completed inputs.
