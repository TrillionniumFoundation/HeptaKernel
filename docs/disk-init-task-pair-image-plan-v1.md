# Genuine boot consumption of the paired image plan

The image-plan runtime appends one closed HIA object to the preserved
110-object paired-domain bootstrap. A successful domain initializer now
continues to `native_task_pair_image_plan_v1` with the actual legacy claim and
actual paired-domain record produced by that same boot. The machine records
the planner's full-width result and stops after the plan is published.

This is an experimental continuation of the frozen 110-object image. Its
predecessor runtime report has SHA256
`d1e57bffff928f7345f8d89774d3920f463559163a18b7c8a9b6fb93da1b1c97`.
It does not select a new default runtime or qualify the current main branch's
other changes. The complete predecessor source identity and all original
objects remain prerequisites for building and replaying this continuation.

## Actual call and storage

The added assembly first tests the complete domain result in `RAX`. A refusal
branches to the original halt. Success supplies these six scalar arguments:

| Register | Value |
|---|---|
| `RDI` | Address of the genuine `user_memory_work` public claim |
| `RSI` | 256 |
| `RDX` | Address of the genuine `task_pair_bootstrap_pair` |
| `RCX` | 49,408 |
| `R8` | Address of fresh `task_pair_image_plan` |
| `R9` | 1,024 |

The plan occupies `[0x561000,0x561400)`. Three observation words follow at
`0x561400`: full-width return, call marker and completion marker. The resident
image ends at `0x562000`, below the original `0x5de000` ceiling. All earlier
writable symbols and the four existing stacks retain their addresses and
capacities. The added assembly contains no stack-pointer instruction.

The new object has SHA256
`59c213ed21747c77b49539b7ce32f249643e437a1d96c50a2eff90a361da338a`.
It is the exact object from the separately qualified 2,589-call native
campaign. The continuation uses 111 complete objects and retains all 147
existing native external call relocations. The planner has no imports or
external call relocations. Complete native text, exported symbols, relocation
destinations and metadata sections are bound to both the linked ELF64 image
and the bootable ELF32 container.

The original 110-object verifier executes from its preserved original source
root. The planner's strict saved verifier executes against the original R3
report without recompiling or calling the subject. Sealed immutable object
descriptors feed the linker; original files are checked again afterward. The
ordinary image planner's earlier stack bound is insufficient by itself, so
the original full boot analyzer also traverses the new assembly call site and
the planner graph with the unchanged 65,536-byte capacity and original margin
policy.

The R2 actual image build passes with **65,056 / 65,536 bytes** required by
that complete analysis. The first R1 attempt stopped before linking because
the source-derivation helper includes text through the next function
definition; the final copied binder accidentally included the module
entrypoint. R2 adds an explicit terminating definition in a fresh source tree.
Both the original R1 failure and its unchanged source remain retained.

## Preserved checks

The builder retains four complete predecessor binding functions. Their full
source bodies must equal the original bodies after a short declared list of
invertible substitutions: object count, added-object count, resident end and
the domain's former final jump. The original pair binding is copied without
body changes. All original 110 writable symbols are checked, including the
domain arena; the domain's own original placement proof still uses its
105-object predecessor. The new plan and result roots are independently
excluded from every earlier resident root.

The guest observer retains the complete legacy workspace, pair and domain
observers. Source comparisons check the copied observers, including their
physical-page and table checks. One additional hardware breakpoint observes
the actual planner call with the full register arguments, original CR3,
interrupts clear and original boot stack. The observer writes no guest data,
registers or instruction bytes.

For successful boots, the independent image specification compares all 1,024
output bytes against the genuine 256-byte old claim and 49,408-byte pair.
It also compares the complete old claim workspace, pair/work records, domain
arena, prior ownership and lease records, boot context and system context
across the planner. Live table changes remain limited to the original
hardware accessed/dirty-bit rules. Original six user frames, all twelve
candidate frames and the complete reserved workspace keep their bytes.

The six-case guest matrix uses PC and Q35 machines with 64, 128 and 32 MiB.
The 32 MiB cases cannot construct the right domain and must skip both the
domain initializer and planner. Their zero call markers and still-zero output
are checked as an uncalled refusal path. The other cases observe one actual
planner call each. Saved replay reads the original snapshots and transcripts;
it does not boot another machine.

The first complete guest campaign passes all six cases. It records four
genuine plan publications and four actual planner calls, with two missing
right-domain refusals that skip the planner. The retained transcripts show
four hardware breakpoints in each successful case and two in each refusal
case. These are actual guest observations in the frozen R2 image, with no
physical copying or user-task activation performed.

## Frozen source versus current main

The recovered 110-object runtime and guest inputs comprise 608 exact files.
The following original dependencies differed from the inspected main checkout
when this experiment was prepared:

- `compatibility/ext2-readonly-abi.json` and `compatibility/ext2-vfs-import-abi.json`.
- `src/ext2_readonly.hepta` and `src/ext2_vfs_import.hepta`.
- `tests/disk_init_exec_fetch_build_support.py`,
  `tests/disk_init_exec_prepare_runtime_build_support.py`,
  `tests/disk_init_exec_start_build_support.py` and
  `tests/test_disk_init_callback_finish_transport.py`.
- `tools/build_disk_init_runtime.py`, `tools/disk_init_runtime.mk` and
  `tools/ensure_disk_init_runtime.py`.

Those current files are not replaced by the experimental source delivery.
The preserved copies and exact reports identify the tested image. A build
against a changed dependency set must form and qualify its own graph; success
of this frozen graph cannot be attributed to that different version.

## Reproduction

Run these commands from a fresh copy of the recorded frozen source tree,
including the additive source files. The native and predecessor reports must
retain their exact original identities and all referenced files. Use an
existing private temporary directory when the host's default temporary
filesystem cannot accept new files.

```sh
TMPDIR=/absolute/private/tmp python3 -I -S -B \
  tools/build_disk_init_task_pair_image_plan_v1_runtime.py \
  --prior-report /preserved/domain-bootstrap/runtime-r1/report.json \
  --native-report /preserved/image-plan/qualification-r3/report.json \
  --strict-report /preserved/image-plan/strict-saved-r1.json \
  --output /fresh/image-plan-runtime
TMPDIR=/absolute/private/tmp python3 -I -S -B \
  tests/test_guest_disk_init_task_pair_image_plan_v1.py \
  --runtime-report /fresh/image-plan-runtime/report.json \
  --qemu /qualified/runtime/run-qemu \
  --qemu-binary /qualified/runtime/usr/bin/qemu-system-x86_64 \
  --output /fresh/image-plan-guests
TMPDIR=/absolute/private/tmp python3 -I -S -B \
  tests/replay_disk_init_task_pair_image_plan_v1.py \
  --report /fresh/image-plan-guests/report.json
```

## Remaining physical transition

The runtime emits the seventeen-operation plan and stops. It does not allocate
the required exclusive scratch, create aliases for the twelve physical pages,
revoke the legacy claim, grant the new owners, execute page copies, construct
the final user stacks or activate a new task. The domain contexts remain
uncommitted metadata. The ordinary image apply component and the privileged
ownership/alias adapter must independently establish those later contracts.
Full Linux acceptance remains `HOLD`.
