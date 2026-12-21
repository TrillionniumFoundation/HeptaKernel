# Native disk-init physical workspace claim

This explicit candidate adds one HIA coordinator that admits, clears and retains
the pre-reserved physical workspace before the existing disk-init PMM and user
paging calls. It does not select a new default runtime.

## Scope and actual executions

The four-object component contains the new claim plus the unchanged RAM-admission
caller, E820 provider and reservation provider. Its 18 subject-object compiles and
four native gates completed. The complete ordinary-call stack bound is 39,520
bytes against the unchanged 65,536-byte budget.

The host campaign has three distinct execution categories:

| Category | Entries | Result |
| --- | ---: | --- |
| Original four-object graph, normal returns | 145 | Complete before/after roots match the independent byte model |
| Original four-object graph, private child interruption | 2 | SIGSEGV at zeroing offset 0 or 524,288; no generation or retain publication |
| Separate substituted RAM-status provider | 6 | Exact full-u64 propagation, including nonzero values with zero low 32 bits |

The two interruptions are private host mappings, not recovered kernel faults.
The six substituted-provider entries receive no original-RAM-provider credit.
That separate control graph used two additional compiles and one native gate.

The linked runtime preserves all 101 original native objects byte for byte and
adds only the claim and original RAM-admission caller. Its 103-object image binds
all 133 native external relocations, complete allocated metadata, boot observer
relocations and both ELF forms. The original four complete-image stack checkers
pass; the boot requirement remains 65,056 bytes against 65,536. No stack budget
was increased.

The PC/Q35 campaign completed eight actual boots with the locked QEMU 10.0.13:

| Cases | Image | Result |
| --- | --- | --- |
| PC and Q35, 32 MiB, 1 KiB ext2 | Original candidate image | Full zero and retain; 66 user syscalls per boot |
| PC and Q35, 64 MiB, 4 KiB ext2 | Original candidate image | Full zero and retain; 88 user syscalls per boot |
| PC and Q35, generation 1 | Explicit initialized-data fixture | Full-u64 -16; original payload, guards, control and PMM preserved |
| PC and Q35, generation 2^32 | Explicit initialized-data fixture | Same refusal before the nested workspace RAM-admission call |

The four positive boots execute one unchanged production candidate image and
complete 308 original user syscalls. The four negative boots use two declared
ELF input variants. These only materialize the existing NOBITS extent and set
the control-root generation; their entry, physical addresses, entire executable
segment and all native instructions remain identical. The harness compares
both complete PT_LOAD extents and reconstructs every original ELF byte through
an inverse projection. It does not claim all eight boots use one ELF digest.

Across the eight boots, the observer compares 8,388,608 payload bytes, 65,536
guard bytes and 197,120 control bytes. The guest starts paused, allowing the
entire preboot physical input to be read before its first instruction. The
observer then uses read-only QMP observations plus stop, resume and quit.
It does not patch live guest memory.

## HIA state and order

The exported interface is
`native_disk_init_workspace_claim(boot: readbuf, control: mutbuf, payload: mutbuf)`.
The exact view lengths are 16,384, 24,640 and 1,048,576 bytes.

The control root has eight full-u64 words followed by the unchanged 24,576-byte
RAM-admission record:

| Byte offset | Meaning |
| ---: | --- |
| 0 | Phase: fresh 0, admitting 1, zeroing 2, retained 3, failed 4 |
| 8 | Generation |
| 16 | Nested workspace RAM-admission call count |
| 24 | Exact nested admission status |
| 32 | Completed zero byte count |
| 40 | Physical payload base |
| 48 | Physical payload length |
| 56 | Retained flag |

All shapes are checked before any root access. All 64 header bytes must initially
be zero. A nonzero byte, including any high generation byte, returns full-u64 -16
without reading the boot or payload or entering the nested RAM-admission provider.

The successful path marks ADMITTING, invokes the original RAM provider once,
and saves its exact full-u64 result. Only exact zero proceeds. Nonzero results
publish FAILED and return unchanged, leaving the payload untouched. ZEROING
precedes the first payload store. The full one-MiB byte loop must finish before
generation, byte count and physical identity are written. The retained flag is
written last.

The host interruption probes retain phase ZEROING with generation, completed
byte count, physical identity and retained flag all zero. The complete RAM
record remains valid, and the payload is exactly the observed zero prefix plus
the untouched suffix. These observations establish fail-closed publication at
those two interruption points; they do not establish fault recovery.

This is a one-shot single-CPU boot operation. The HIA function's ordinary view
types do not establish a physical address by themselves. The actual caller
binding supplies that authority. No SMP synchronization, dynamic lease transfer
or generation reuse is qualified.

## Actual physical authority and placement

The new boot call is inserted after successful original memory admission and
before PHASE 2, the PMM coordinator and user paging. Its payload view is exactly
[0x620000, 0x720000); the admission reservation includes both page guards,
[0x61f000, 0x721000).

The actual boot snapshot is passed to the unchanged RAM-admission graph. The
guest observer recomputes that graph's complete record from the saved 16,384-byte
snapshot. It also verifies the original memory-admission receipt rather than
assuming a synthetic E820 map.

The workspace is already inside the existing permanently excluded PMM prefix
[0, 0xc01000). This candidate does not allocate it from the general PMM and does
not report a new PMM allocation receipt. The actual PMM arenas and six initial
user frames are independently read back and remain outside the workspace and
its guards.

The candidate extends the kernel end from 0x4d2000 to 0x4d9000. The additional
resident extent is 28,672 bytes; the new control root occupies
[0x4d2000, 0x4d8040). Existing roots and all four stack extents retain their
addresses. The final image retains 1,073,152 bytes below the existing 0x5df000
ceiling. The actual ELF placement proof checks disjointness against the reserved
DMA, context, snapshot, loader-alias and physical-workspace extents.

After normal user paging and loader execution, all 258 page-table words for the
workspace plus its two guards are still zero. The claim does not activate
mapping. The existing user chain and its original complete-memory observers run
unchanged on all four positive boots.

On the generation refusal path, the complete 512-byte runtime context is
compared, including the full-u64 -16 status and the separate fail flag. The
original stop reporter is called exactly once. The PMM root is byte-identical
to its pre-instruction snapshot, and no user-frame claim starts.

## Reproduction and evidence

The new component and host entry points are:

- `tests/disk_init_workspace_claim_build_support.py`
- `tests/test_disk_init_workspace_claim.py`
- `tools/build_disk_init_workspace_claim_runtime.py`
- `tests/test_guest_disk_init_workspace_claim.py`
- `tests/replay_disk_init_workspace_claim.py`

The runtime builder deliberately binds one exact qualified 101-object predecessor,
its full original-verifier readback, and the new four-object component. It is an
explicit experiment with those preserved inputs, not an alternative generic
validator for arbitrary historical reports. Its command shape is:

```sh
python3 tools/build_disk_init_workspace_claim_runtime.py \
  --baseline-report "$BASELINE_REPORT" \
  --baseline-readback "$BASELINE_READBACK" \
  --component-report "$CLAIM_COMPONENT_REPORT" \
  --output "$NEW_RUNTIME_DIRECTORY"
python3 tests/test_guest_disk_init_workspace_claim.py \
  --runtime-report "$NEW_RUNTIME_DIRECTORY/report.json" \
  --qemu "$QUALIFIED_QEMU_WRAPPER" \
  --qemu-binary "$QUALIFIED_QEMU_BINARY" \
  --output "$NEW_GUEST_DIRECTORY"
python3 tests/replay_disk_init_workspace_claim.py \
  --guest-report "$NEW_GUEST_DIRECTORY/report.json" \
  --host-report "$HOST_REPORT" \
  --output "$NEW_REPLAY_REPORT"
```

The saved-evidence replay executes no new subject call or guest. It rechecks
source and tool identities, all output files, actual image selection, initialized
data projections, QMP command ordering, complete physical observations and the
153 saved host entry traces. Host allocation-guard checks remain evidence of the
original executing harness; the host trace does not contain their raw allocation
bytes, and replay does not relabel those checks as fresh guard comparisons.
Actual guest guard bytes are present and independently compared in full.

Failed component and runtime attempts and the first two guest campaigns remain
failed evidence. The first guest campaign detected a QEMU reset-loader ordering
problem before executing its first generation negative case. The second ran the
negative HIA call but an observer incorrectly compared the fail flag with the
status. The final observer compares the entire runtime context. Neither earlier
campaign is presented as a completed eight-case qualification.

## Next integration boundary

The existing `default_task_workspace_activation.hepta` component already
implements the privileged compare-exchange leaf installation, fence and CR3
reload. This claim does not duplicate it.

A subsequent explicit coordinator must join this pre-paging physical claim to
the owner-v2 mapping/retirement graph and then that existing activation entry,
after the original loader aliases have been retired. It must preserve the
current table, before-image and candidate identities, IF=0, guard leaves and
one-shot generation throughout the handoff. The activation component's stricter
resident ceiling is 0x5de000; this image currently remains below it.

The existing owner-v2 retirement graph needs 714,624 bytes of ordinary resident
roots and has a 63,808-byte complete component stack bound. These figures identify
a feasible next placement exercise; they are not an integrated final-image
proof. The exact combined resident layout and all four full-image stack proofs
must be redone for that coordinator.

Default selection, activation in this runtime, exclusive task leases, transfer
or release, SMP, dynamic physical allocation and mid-install recovery remain
open. Full Linux acceptance remains HOLD.
