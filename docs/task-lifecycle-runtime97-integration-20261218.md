# Task authority and paired-pool integration on runtime97

This batch adds the existing task-authority, disjoint paired-pool and isolated
normal task-pair implementations to runtime97 base
`61aaef44a4035141cdaa0827238610fbf999b045`. It preserves the default kernel
build, boot assembly and runtime97 providers. The source origin is
`aefbc213500a22e98a53578fccb6155ffef02c23`; the exact 39 imported paths and
before/after SHA-256 identities are recorded in
`validation/task-lifecycle-runtime97-20261218/source-imports.json`.

Thirty-six imported paths are byte-identical to that origin. The isolated
task-pair observer, its workflow and observation document change to use
private QMP subprocess pipes, include the focused transport test and record
the new 209-file observation source set. The native/image source sets remain
175/203. The three HIA sources total 5,983 lines and retain their original
contracts and provider objects.

## Fresh qualification

All results below were obtained from this integration worktree, using the exact
released compiler profiles and capacity-24 native prelink gate. They are
working-source results bound by complete source identities. Qualification of
the later publication commit by GitHub Actions is a separate result.

| Component | Actual result | Exact boundary |
|---|---|---|
| Default task authority | PASS; 7,827 attempted and returned native calls | Ordinary fully allocated buffers; no active-task hardware or guest credit |
| Default paired pool | PASS; 1,636 attempted and returned native calls | Independent complete byte/ownership models and root guards; physical addresses remain data |
| Isolated pair native graph | COMPILED; 3 objects, 12 records, 4 relocations | Both complete original providers and all original exports preserved |
| Isolated pair images | STATIC_PROVED; 8 cases, 19 complete native objects each | Every final-image boot/fault/syscall/IRQ stack graph checked |
| Isolated pair normal PC/Q35 matrix | PASS; 16 guests, 120 owner entries | Fixed pair, actual normal CPL3 execution, retained resources |
| QMP pipe test | PASS; 7 focused cases | No guest or native subject executed |
| TR/UTF-8/RF pure test and replay | PASS | 4 accepted/33 rejected TR cases, 4 accepted/4 rejected persistence cases, 23 complete frame models |

The authority, pool and isolated-pair standalone stack requirements are
53,872, 62,080 and 58,480 bytes respectively under the unchanged 65,536-byte
budget. All use the original `3 * (8 + complete export bound) + 4096` rule.
The full pair images separately preserve boot 65,536, fault 16,384, syscall
262,144 and IRQ 262,144 reservations and their original complete-image rule.

The runtime matrix compares 104 complete trace rows (2,850,816 bytes), 20,480
final authority bytes and 393,216 parent/child bytes. It observes 16 initial
entries, 16 PIT entries, 88 syscall entries and 56 completed syscall returns,
including eight restorations of blocked-parent continuations and sixteen
bounded child terminations. Each guest copies four status bytes through the
fixture's fixed mapped status page. Original provider counts remain attribution
from bound control flow rather than independent provider-entry instrumentation.

The first QEMU process failed before startup because a filesystem-bound Unix
listener was unavailable. Its original report, stderr and inputs are retained.
Its `guest_executions: 1` field counted a spawned process; it supplies **zero
observed HIA entries and no successful guest qualification**. The independent
fresh stdio matrix supplies all sixteen qualified guests. No permission or
sandbox setting was changed.

QMP still permits only capabilities, status, register reads, a stop after the
guest reaches normal HLT, four exact post-stop memory captures and quit. The
runner does not resume or mutate guest execution. Its pipe helper bounds line
length and read time, preserves received bytes and closes its pipes on failed
negotiation. Every new attempt and final runtime receipt records
`qmp_transport: stdio`. The summary records both the wrapper identity and the
actual QEMU ELF identity, plus a fresh readback of the captured runtime manifest
and all its files.

## Reproduction and evidence

`tools/task_lifecycle.mk` adds these targets through one Make include:

```sh
make test-task-lifecycle-native \
  HEPTA_COMPILER=/absolute/path/to/core-compiler/native-compiler \
  HEPTA_LINK_VIEWS_COMPILER_DIR=/absolute/path/to/views-compiler \
  HEPTA_LINK_DISJOINT_COMPILER_DIR=/absolute/path/to/disjoint-compiler

make test-task-pair-normal \
  HEPTA_COMPILER=/absolute/path/to/core-compiler/native-compiler \
  HEPTA_LINK_DISJOINT_COMPILER_DIR=/absolute/path/to/disjoint-compiler \
  QEMU=/absolute/path/to/qualified-qemu
```

Each invocation requires fresh output directories and preserves earlier
evidence. The aggregate host target runs both independent prepared models,
strict native builds and complete native behavior campaigns. The guest target
builds all eight images and runs the full sixteen-guest matrix. Source
identities are reread and each successful behavior campaign performs its own
complete replay before returning success. The equivalent commands were run
for this checkpoint; the new Make targets were additionally dry-run checked.

The validation directory contains exact original reports, an import map,
current source manifest and a compact summary. `task-pair-normal-evidence.tar.xz`
retains complete pair native/image inputs, all sixteen raw captures, prepared
models, transport tests, pure tests and the original failed startup. Its member
manifest binds every archived file. The complete host root journals and their
larger combined archive remain in ignored `build/`; the committed component
manifest gives their exact SHA-256 identities and locations. The complete host
journals are intentionally not added as a large Git binary. Reports retain
their original absolute paths; relocating evidence does not silently rewrite
their provenance or make a replay portable.

The imported authoring documents retain their historical statuses and result
dates. The fresh reports and this integration note supply the current results;
historical CI results are not counted again as new execution.

## Remaining default-runtime ownership work

This batch does not make the default disk-init image a generic two-task system.
The fixed pair retains resources and proves neither slot reuse nor reclamation.
The result keeps default wait4, fork, general scheduling and full Linux
acceptance at HOLD.

The next implementation boundary is the existing versioned domain-owner and
domain-aware consumer family. The paired pool emits HKDDOM01 domains with
separate physical windows and code/stack/data role ordering. Old HKPMM001 and
HKUSR001 consumers require the original full-window layout and exact owner
set; their guards remain intact. A copied pristine pool cannot grant a
second task ownership of the same physical pages, and a slot ordinal or book
generation cannot substitute for a live task incarnation.

Follow-up integration needs the genuine new owner checker, explicit domain
paging and VM request/state/transition consumers, then versioned usercopy and
unique bootstrap admission. Actual context/paging/copy/guard allocations,
immutable pair provenance, cross-task nonoverlap, current-task CR3/TSS/GS
identity, continuation selection and cleanup still require complete default
image wiring and fresh four-stack/runtime evidence. Supplied witness fields
remain ordinary input data until an actual hardware transition is observed.
