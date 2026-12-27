# Native owned-task stack reclamation v7

This version connects an actual two-task IRQ/IRET lifecycle to physical stack
page recycling in one closed guest. It specializes the frozen v6 registration
retirement source for two page-aligned task allocations, keeps the original
38-function native private core unchanged, appends the unchanged v1 recycler
private body, and adds native initialization and lifetime gates.

It does **not** release the original unrelocated v5 stack allocations, install a
replacement IRQ task, change a production default, revoke every identity-map
alias, or provide general SMP reclamation. The old v5/v6 files and their evidence
remain unchanged. The original unaligned stack locations are retained as unused
permanent placeholders; actual task execution here uses owned pages.

## Native operation and physical layout

The guest is one BSP under QEMU TCG. Normal task execution performs eight actual
APIC timer deliveries and eight real IRQ/IRET context changes using the frozen
RF interrupt provider. After the source is quiesced, all 256 IDT gates and the
dispatch slot point to the permanent failure sink. Native SIDT checks the loaded
descriptor. The unchanged 300-byte restore provider transfers the last task to
permanent control stack 0 without returning. The adapted v6 operation exhausts
the shared epoch, writes the tombstone, and clears the registration and saved
frame roots. Its original public re-entry refusal tests execute before recycling.

Four ordinary `const` instructions in f38, f39, and f40 specialize the two stack
tops and two uses of the parked frame address. No instruction in the original
f0–f37 private core changes. The native comparison binds the exact four MOVABS
immediates and every other original private byte. The combined native object is
independently compiled twice with the locked compiler; its complete unrenamed
object is 156,816 bytes with SHA-256
`205938ddff51045ca5ca6e81d18e84d3b48c87a29bfe020850769fdff9ae5a6a`.

All offsets below are relative to the actual CR3/PML4 BSS base. Link and saved
image admission independently check complete intervals, ELF32/ELF64 forms, old
BSS, new observations, unused gaps, guards, and every caller relocation.

| Allocation | Offset or size | Lifetime |
| --- | ---: | --- |
| Original BSS and v6 observations | From 0 to the exact retained end | Permanent |
| Legacy task 0 placeholder | 32,912; 16,392 bytes | Permanent, unused, all zero |
| Legacy task 1 placeholder | 49,312; 16,392 bytes | Permanent, unused, all zero |
| Native FS slab | 524,288; 45,056 bytes | Permanent |
| Complete 64-word owner ledger | FS + 3,584; 512 bytes | Permanent |
| 64-page owner pool | 569,344; 262,144 bytes | Native generation ownership |
| Task 0 body | Pool pages 0–3; 16,384 bytes | Recycled after retirement |
| Task 0 high guard | Pool page 4 | Remains owned at generation 1 |
| Task 1 body | Pool pages 5–8; 16,384 bytes | Recycled after retirement |
| Task 1 high guard | Pool page 9 | Remains owned at generation 1 |
| Other pool pages | Pages 10–63 | Free at generation 1 and untouched |
| Native bootstrap stack | 835,584; 65,536 bytes plus high guard | Permanent |
| Reclamation control stack 1 | 905,216; 65,536 bytes plus high guard | Permanent |
| New observations | From 974,848 to the exact observer end | Permanent |

Both task allocations retain the original 16,392-byte logical geometry: a 16
KiB body and an eight-byte high guard. The high guard now occupies its own
permanently owned page. Low guard words are part of the body and are scrubbed
only after the task lifetime ends. Every old placeholder and high guard is
checked separately.

### f42: one-shot native initialization

The frozen v1 recycler rejects generation zero and requires BSP GS=FS. The boot
caller sets those MSRs before the existing IRQ descriptor setup, switches to a
permanent native bootstrap stack, and invokes f42. No assembly or host routine
preloads the ownership ledger.

The native operation admits bounded aligned CR3-derived FS, IF=0, GS=FS, zero
original registration/frame/epoch/generation roots, and all 64 zero ledger
words. Exact CAS operations establish free generation 1 (`1024`) in every word.
A partial initialization returns 2 and quarantines the caller; it never resets
or rolls back an established generation. Repeated initialization returns 1 and
preserves the ledger.

The actual frozen recycler export f41 is called ten times with generation 1 and
claim operation 0. It moves pages 0–9 from `1024` to `1025`. A duplicate claim
returns stale status 9. The initial complete ledger and the complete ledger
after every native call are retained. Task frame construction and first task
restore occur only after the ten actual native claims.

### Retirement and another nonreturning restore

The real v5 lifecycle runs on the claimed pool stacks. Its native CALL records,
actual last IRQ frames, both bodies, and guards are observed before reclamation.
The adapted v6 f38 still checks epoch 4 and scheduler generation 8. It produces
the same tombstone, zero R80 tail, zero two frame roots, exhausted epoch
`2^64-2`, and unchanged scheduler generation 8. Original cooperative ownership
initialization, acquisition, selection, mutation and release entries refuse the
old registration, including retained copies.

A genuine QMP stop must catch RIP in a finite pre-reclaim PAUSE loop. It saves
the complete image and BSS while the old stack bytes still exist. A missed
window is an original failure; no reconstructed snapshot or inference from
completion substitutes for it.

After that stop, the **same unchanged native restore provider** transfers from
permanent control stack 0 to permanent reclamation control stack 1. The immutable
frame has a fresh RIP, exact separate RSP, RFLAGS=2, CS=24, SS=16, RBP=0, and
fourteen other independent GPR canaries.

The first entry instructions store all 15 incoming GPRs and RSP with RIP-relative
stores. Before any stack access, they check the separate RSP and all recorded
GPR values. Complete entry bytes, branches and the first PUSHFQ are bound. The
trace independently checks actual incoming CPU values and their exclusion from
both old bodies. Control stack 1 was physically zero except its guards at the
pre-reclaim stop. There is no active old frame-pointer or return chain. Control
0's two new return records remain in permanent storage; its eight exact native
restore writes are checked over the complete BSS.

Historical old addresses intentionally remain in permanent observer records and
unreachable old control-stack locals. They are not described as erased addresses
or globally revoked aliases. The lifetime proof concerns which saved frames,
IRQ routes, current registers, active stack, and cooperative ownership entries
can resume this closed caller.

### f43: native retired-owner reclamation gate

The gate takes `(expected_allocator_generation, failure_sink, sidt_scratch)`.
It returns 0 after complete recycling, 1 after failed admission, or 2 after a
failure following native context transfer or partial ownership changes. The
caller halts on partial failure without rollback or further allocation. The
disjoint current stack is an explicitly checked caller premise, not an invented
native RSP intrinsic.

Before changing ownership the gate checks:

- Exact allocator generation 1, IF=0, bounded aligned CR3 and the exact FS pool.
- Original GS dispatch descriptor, canonical scratch address and bounded sink.
- Tombstone, every cleared registration word, exhausted epoch, two zero saved
  frame roots and unchanged scheduler generation 8.
- Native quiet hardware state, actual SIDT and all detached gates/dispatch.
- All 64 ownership words: ten pages owned at generation 1 and 54 free at 1.
  Logical roots and the complete ledger are checked again.

The gate writes GS=FS natively and verifies it. It invokes the unchanged f41
retire operation for all eight body pages, then the unchanged recycle operation
for those same pages. Native CAS scrub covers every 512-word page, fences and
rereads zero contents, and publishes free generation 2 (`2048`). Guard pages 4
and 9 are skipped. Native postconditions check the entire ledger and retired
logical roots.

The next genuine QMP stop must catch RIP in the separate post-scrub PAUSE loop.
All eight actual physical pages must be zero and free at generation 2, including
old CALL/return words and genuine IRQ frames. Only after resuming does the caller
try eight stale generation-1 claims (all refuse), claim eight pages at generation
2, and fill every word with new owner data. The final actual dump checks `2049`
ownership and complete new contents. Both old raw-frame predicates return false.

## Actual cases and saved verification

The release campaign selects all four cases on both `pc` and `q35`. Every case
has its own actual boot and original eight-IRQ lifecycle.

| Case | Actual stimulus | Required outcome |
| --- | --- | --- |
| `native` | Exact generation, retired roots, separate control stack | Eight pages scrubbed, advanced, claimed and reused |
| `wrong-generation` | Gate receives generation 2 while pages are owned at 1 | Native status 1; all ten owned pages unchanged |
| `live-frame-root` | Explicitly recreate canonical parked-frame root after retirement | Native status 1; no page released |
| `old-stack-target` | Actual restore frame targets old task-0 stack | Entry rejects before stack use or any reclaim call |

Saved verification rechecks exact compiler roles, each attempted compilation,
original sources, all four linked native providers, every caller section, and
the complete ELF32/ELF64 images. It reassembles, relinks, and reconverts each case
using retained absolute tool paths and compares every resulting byte. Saved
replay starts zero new HIA compiler processes and zero new guests.

The raw QMP wire and decoded journal are rebound to each ordered stop,
CPU/status/PIC observation, and complete physical dump. Empty acknowledgements
and exact integer IDs are required. The CPU trace binds each public call and
return, SysV arguments/results, private entries, source IRQ prefix and native
nonreturning restore chains. The final halted CPU is checked again for
CPL/CS/SS, CR0/CR2/CR3/CR4/EFER, FS/GS, RFLAGS, IDTR, exact RIP/RSP and RBP=0.
Control registers must equal the actual pre-reclaim CPU across every physical
phase. Every unrelated BSS byte is compared at the true pre-reclaim, post-scrub,
and final stops.

The focused tests replay actual retained guests. Semantic corruptions receive
fresh artifact hashes before admission. They cover initial native claims,
epoch/generation reset, revived frame roots, missed PAUSE windows, final-data
substitution for scrub evidence, surviving return records, guard/unrelated-byte
changes, wrong return stacks, missing native body entries, changed loaded code,
final CR3/FS corruption and malformed QMP replies.

## Reproduction

Use the exact checkout, a new output root, and separately qualified base
compiler, RF compiler and QEMU runtime:

```sh
python3 -I -S -B tests/test_x86_owner_stack_reclaim_qemu_v7.py \
  --compiler-dir /absolute/base-compiler \
  --rf-compiler-dir /absolute/rf-compiler \
  --qemu-runtime /absolute/qualified-qemu/runtime \
  --output /absolute/new-campaign/run
```

Replay the saved run and execute retained-evidence corruption controls:

```sh
python3 -I -S -B tests/test_x86_owner_stack_reclaim_qemu_v7.py \
  --verify-report /absolute/new-campaign/run/report.json
HEPTAKERNEL_STACK_V7_EVIDENCE=/absolute/new-campaign \
  python3 -I -S -B tests/test_x86_owner_stack_reclaim_v7.py
```

The compiler and QEMU executable environments are independently retained
prerequisites. An evidence archive is neither a bundled toolchain nor a signed
attestation. Use the exact qualification artifacts and source closure recorded
by the campaign. Each new compile and each new guest is counted separately;
saved replay is not credited as another guest.

## Remaining production boundary

This closes physical ownership and reuse for the explicitly relocated closed
two-task caller. The original unrelocated v5 stacks, allocation from a firmware
memory map, default runtime teardown, constructing a new registration after
permanent epoch exhaustion, shared mappings, asynchronous observers, DMA/NMI,
and general SMP quiescence remain separate work. Large-page identity mappings
remain active. No global TLB/alias revocation or arbitrary privileged-caller
safety follows from these experiments.
