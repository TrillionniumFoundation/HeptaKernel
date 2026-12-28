# Native bitmap memory-start guest integration v2

## Result and scope

The accepted 2026-12-27 campaign executes the complete HIA cold-boot admission
and bitmap memory-start path: 26 guest boots, 52 call records, 72 completely
written and verified physical pages, and eight detected fault controls.
Independent saved-evidence replay rejects 17 mutations with zero new subject
compiles, subject calls, or guest boots.

The final aggregate image contains eleven native HIA objects and fits the
existing 65,536-byte stack policy. Reports retain
`default_runtime_installed=false` and `full_linux_acceptance=HOLD`.
Coverage is bounded to QEMU PC/Q35, one x86-64 CPU, TCG, identity-mapped
physical memory, and Multiboot without modules. This campaign does not establish
default-entry adoption, full Linux coverage, SMP, general firmware, userspace,
drivers, or long-running allocation/release workloads.

## Native graph

The aggregate owner is `src/disk_boot_bitmap_memory_start_v1.hepta`.
Its exact 77,920-byte state contains boot work [0,16384), memory work
[16384,77888), and counters [77888,77920). HIA validates the shape, performs
cold-boot admission, preserves memory/counters on refusal, and starts memory.

The complete production graph contains:

| Role | Source |
| --- | --- |
| Aggregate owner | `disk_boot_bitmap_memory_start_v1.hepta` |
| Compact memory-start | `disk_init_memory_start_compact_v1.hepta` |
| PMM boot caller | `disk_init_arena_pmm_linux_bitmap_v2.hepta` |
| Initial claim caller | `disk_init_user_memory_claim_linux_bitmap_v2.hepta` |
| Arena discovery | `pmm_multi_init.hepta` |
| Bitmap adapter | `pmm_multi_arena_linux_bitmap_adapter_v1.hepta` |
| Bitmap allocator | `pmm_contiguous_linux_bitmap_v2.hepta` |
| Cold-boot owner | `disk_boot_memory.hepta` |
| Multiboot parser | `multiboot_mmap.hepta` |
| E820 admission | `e820_region.hepta` |
| Reservations | `reservation_gate.hepta` |

All source paths are under `src/`. The ten-object baseline uses the original
`disk_init_memory_start.hepta` with separate assembly boot/memory calls.
The aggregate calls its HIA owner once per attempt. Boot-provider adaptations
change only the export/profile and check the inverse transform. Guest graphs
contain real providers throughout.

Thirteen subjects (eleven production roles, original caller, wrong-counter
control) compile twice under an empty PATH with byte-identical outputs.
Three full graphs pass the existing native prelink gate; eight image variants
are linked. The campaign binds 230 source inputs, 551 build artifacts, and
61 build commands. Owner/compact ABI contracts and the compact reference
source are explicitly bound.

## Physical oracle

The observer records the real Multiboot request and full physical input roots.
Zero-page tags and complete nonzero pages reconstruct every input byte.
The Python oracle independently computes boot admission, canonical firmware
rows, receipts, and the memory-start request from captured physical data.

Every guest emits two complete before/after state snapshots, statuses,
call-stage attribution, and outside guards. Checks cover initial bytes,
immutable request, continuity, modeled memory/counters, and refusal preservation.
After success, six native claim addresses must match the independent model,
be aligned, bounded, and distinct. All 512 words of each page are written,
read back, and emitted for full-content verification.

The existing model leaves specified PMM scratch ranges unconstrained.
Two 64-byte private adapter I/O areas are also excluded from its exact
comparison; their reserved eight-byte gaps must remain unchanged.
Defined receipts, state, guards, and physical effects are checked. The separate
compact-caller equivalence test compares original/compact callers against the
same real providers, including private scratch bytes.

| Variant | Machine/RAM | Boots | Observation |
| --- | --- | ---: | --- |
| Ten-object baseline | PC/Q35, 16/32/64 MiB | 6 | 0 then -EBUSY; six pages |
| Eleven-object aggregate | PC/Q35, 16/32/64 MiB | 6 | 0 then -EBUSY; six pages |
| Bad boot magic | PC/Q35, 32 MiB | 2 | -EINVAL twice; memory/counters preserved |
| Short state | PC/Q35, 32 MiB | 2 | -EINVAL twice; all state preserved |
| Low memory | PC/Q35, 8 MiB | 2 | -ENOMEM twice; no page writes |
| Incorrect HIA counter | PC/Q35, 32 MiB | 2 | Counter mismatch detected |
| Corrupted physical page | PC/Q35, 32 MiB | 2 | Exact changed byte and stage 91 |
| Missing page fill | PC/Q35, 32 MiB | 2 | Five writes/five verified pages; stage 91 |
| Stale status | PC/Q35, 32 MiB | 2 | Status mismatch detected |

Fault controls receive no successful page credit. The 72-page total comes
from the twelve normal successful boots.

## Final image and stack

The verifier compares every object's complete linked text with only declared
relative-call relocations applied. It checks actual load segments, permissions,
entry address, target addresses, section bytes, and equality of all allocated
sections between ELF64 and the ELF32 Multiboot carrier.

Stack analysis covers relocated native text at final addresses. The observer
has zero additional stack debt and the physical stack remains 65,536 bytes.
The unchanged policy is `3 * (body_bytes + 8) + 4096`.

| Entry | Body bytes | Required bytes |
| --- | ---: | ---: |
| Original memory-start | 19,656 | 63,088 |
| Compact memory-start | 19,464 | 62,512 |
| Aggregate owner | 20,472 | 65,536 |
| Cold-boot owner | 11,784 | 39,472 |

The compact caller removes 192 bytes from the deepest path. The aggregate
reaches the original limit exactly; future graph changes require another
complete final-image check. The harness normalizes only the verified
`f3 a4` instruction's objdump spelling from unqualified `rep movs` operands
to the shared decoder's segment-qualified form. Shared policy is unchanged.

## Reproduction and replay

Use fresh output directories. Requirements: Python 3, GNU make, an x86-64
assembler driver, GNU binutils, QEMU PC/Q35. The accepted run recorded
QEMU 10.2.1 and exact tool identities.

```sh
make -f tools/disk_init_bitmap_memory_guest_v2.mk
```

The target restores the existing qualified compiler capsule, builds, executes,
then replays in order. File dependencies preserve that order under parallel
make, including a request for several stage targets at once. Public execute
and replay targets also read back their guard receipts when invoked again.
Use fresh paths for a new campaign; an old failed receipt is not reusable.

Output variables are `HIA_BITMAP_MEMORY_TOOLS`,
`HIA_BITMAP_MEMORY_BUILD`, `HIA_BITMAP_MEMORY_EXECUTION`,
`HIA_BITMAP_MEMORY_REPLAY`, and `HIA_BITMAP_MEMORY_TEMP`.
Independent receipts use `HIA_BITMAP_MEMORY_EXECUTION_GUARD` and
`HIA_BITMAP_MEMORY_REPLAY_GUARD`; by default they are siblings of the
original output, with the suffix `.guard.json`.
For already restored tools, the equivalent qualified entry points are:

```sh
python3 -I -S -B tests/test_disk_init_bitmap_memory_guest_v2.py \
  --build /work/bitmap-build --tools /work/qualified-tools
python3 -I -S -B tools/guard_disk_init_bitmap_memory_guest_tools.py \
  --execute /work/bitmap-build/report.json --output /work/bitmap-execution \
  --receipt /work/bitmap-execution.guard.json
python3 -I -S -B tools/guard_disk_init_bitmap_memory_guest_tools.py \
  --replay /work/bitmap-execution/report.json --output /work/bitmap-replay.json \
  --receipt /work/bitmap-replay.guard.json
python3 -I -S -B tools/guard_disk_init_bitmap_memory_guest_tools.py \
  --verify /work/bitmap-replay.guard.json
```

Set TMPDIR to a writable directory if necessary. The original runner remains
unchanged. Its direct execute/replay CLI is the raw internal stage; the guard
above is the qualified public boundary used by Make and CI.

The guard requires a fixed set of five host tools (`cc`, `ld`, `nm`,
`objcopy`, `objdump`) and three compilers (`core`, `views`, `disjoint`).
Those required names are defined independently of the report. Every canonical
absolute path, exact byte count, and SHA-256 is read before launch and after
return. The guard also binds the original input/build reports, QEMU, Python,
the frozen runner, and the complete source catalog. In particular it closes
the original raw replay omission for the disassembler identity. Prelaunch
checks repeat immediately before starting the original runner; normal error
paths retain a failed receipt and attempted post-run readback.

For saved historical evidence, the wrapper invokes the byte-identical
original runner in its recorded producer directory. It compares every
cataloged source with the current checkout, retaining the original absolute
paths. It does not import the runner into its own process or expand the
runner's frozen dynamic import closure.

Replay blocks subject compilation, library loading, native gate loading, and
guest execution. Only the recorded disassembler can run to recompute final
image checks. The guard always requests all seventeen original controls and
requires their exact names, rejection results, and zero new compiles/calls/
boots. Those controls reject trace truncation/trailing bytes/magic, altered
status/state/guards, aliasing or damaged pages, changed operation counts,
empty source/artifact inventories, and false adoption/execution credit.

The independent guard controls modify isolated file fixtures and forbid
external/native execution. They cover missing/extra tool names, decoder and
compiler byte drift, wrong identity types/path/size, runner/report changes,
prelaunch report drift, post-run decoder drift, error-path readback, and an
incomplete original control set. They do not add guest-coverage credit:

```sh
python3 -I -S -B tests/test_disk_init_bitmap_memory_guest_tools.py
```

A guard `--verify` operation checks receipt bindings and current file
identities only; it is not another semantic replay. Identity readback is not
filesystem immutability or protection against a transient concurrent rewrite.
Full semantic replay and final-image/stack checks remain the original
runner's responsibility. None of these additions changes the 65,536-byte
stack, the 26/52/72 coverage, the original 17 controls, or acceptance scope.

The `disk-init-bitmap-memory-guest-v2.yml` workflow first verifies the
705-file accepted capsule, then uses the same Make entries for qualified
tool restoration, native build, guarded execution, and guarded saved replay.
Sparse checkout includes every catalog prefix and only the two required
validation capsules. Fresh outputs live outside the checkout; complete raw
outputs and stage/guard receipts are retained on success or failure. QEMU is
identified by its actual executable and version, without a fixed-version
claim.

## Accepted evidence

`validation/native-disk-init-bitmap-memory-guest-v2-20261227/` contains
a result summary and a 705-file compressed capsule: all accepted build inputs
and outputs, command declarations/status/stdout/stderr, 26 raw guest traces,
qualified compiler files/receipts, and the independent replay receipt.
The manifest preserves original paths, sizes, modes, and SHA-256 values.

```sh
python3 -I -S -B \
  validation/native-disk-init-bitmap-memory-guest-v2-20261227/verify_capsule.py
```

This portable command checks inventory and bytes without extracting or
executing subjects. Full saved semantic replay binds the original absolute
paths and host-tool identities; a new host can run the make target to produce
a fresh bound campaign. Accepted raw directories are
`/home/qq/heptakernel-bitmap-memory-build-20261227-r2` and
`/home/qq/heptakernel-bitmap-memory-execution-20261227-r2`; replay is
`/home/qq/heptakernel-bitmap-memory-replay-20261227-r2.json`.
Earlier probes and diagnostic failures are excluded from accepted totals.


## Additional recorded-tools closure

`validation/disk-init-bitmap-memory-recorded-tools-20261227/` retains the
independent guard controls and one guarded semantic replay of the original
accepted r2 evidence. The frozen 705-member capsule is unchanged. This adds
tool-identity checks around the existing evidence; it credits zero new
subject compiles, native calls, or guest boots. The new workflow requires a
separate successful GitHub run before fresh CI execution can be claimed.
