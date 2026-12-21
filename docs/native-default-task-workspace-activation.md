# Native HIA task-workspace activation: isolated physical terminal

`src/default_task_workspace_activation.hepta` supplies the privileged terminal
between a previously admitted six-page table candidate and the live BSP page
tables. It validates the complete candidate before its first store, installs
all 256 workspace leaves with native 64-bit compare/exchange, and fences and
reloads the current physical CR3. Its unchanged compiler-emitted text has run
in isolated PC and Q35 guests, including actual page reads/writes and hardware
permission faults.

The [retained qualification bundle](../validation/default-task-workspace-activation-20261221/README.md)
contains the complete failed and successful attempts, the fixed-QEMU R3 report,
and independently rehashed archive/readback receipts.

This slice is **isolated-terminal qualified**. The default runtime does not
call it. Physical RAM ownership, the selected task's exclusive workspace lease,
the ordinary mapping/retirement producer chain, allocation followed by physical
zeroing and retain, and SMP activation remain open integration requirements.
The full Linux acceptance state remains `HOLD`.

## Source and evidence boundaries

| Role | Source |
| --- | --- |
| Privileged implementation | `src/default_task_workspace_activation.hepta` |
| Multiboot setup and independent memory/fault observer | `arch/x86_64/workspace_activation_test.S` |
| Isolated link layout | `tests/default_task_workspace_activation.ld` |
| Native compilation, complete-text binding, stack proof and real guest runner | `tests/test_guest_workspace_activation.py` |
| Narrow atomic abstraction rejection controls | `tests/test_default_task_workspace_activation_stack.py` |
| Saved-artifact and stack replay | `tests/default_task_workspace_activation_verify.py` |

The HIA implementation contains 16 source functions under
`hepta.hia.program.kernel-tlb.v1`, exports `f0`, and uses the pinned kernel
compiler directly. Its six invocations in the final campaign comprise two
identical production compilations and two compilations for each of two deletion
controls. No replacement C implementation supplies the terminal. The assembly
observer and bootstrap are explicitly non-HIA test transport.

The related producer contracts are documented in
[the workspace mapping contract](native-default-task-workspace-mapping.md),
[the RAM reservation contract](native-default-task-workspace-memory.md), and
[the retirement owner-v2 contract](native-default-task-workspace-retirement-owner-v2.md).
This terminal consumes their intended mapping shape; the isolated guest does
not execute those three production owners in sequence.

## ABI and caller obligations

```text
f0(root:u64, before:u64, candidate:u64, resident_end:u64) -> status:u64
```

The arguments occupy SysV AMD64 `rdi`, `rsi`, `rdx`, and `rcx`; the result is in
`rax`. Each of the first three values names a 24,576-byte, page-aligned six-table
extent. `root` must be both the identity-mapped address of the live tables and
the exact physical value currently in CR3. `before` is the immutable admitted
old snapshot; `candidate` is the immutable desired snapshot.

The numeric checks establish that all three complete extents are pairwise
disjoint, begin at or above `0x400000`, fit below the caller's page-aligned
`resident_end`, and do not wrap. `resident_end` must not exceed `0x5de000`.
They do not authenticate physical RAM custody or virtual-to-physical identity.
The caller must already establish the trusted identity mapping, own the table
and snapshot storage, protect the snapshots from mutation, and reserve that
storage independently of its active stack and other resident objects.

Execution requires a nonreentrant, exclusive BSP phase. `IF` must be clear;
interrupt masking alone is not an SMP or DMA exclusion protocol. The caller
must prevent another CPU, interrupt or NMI handler, device, or task from using
or changing the workspace or the admitted table state during installation.
It must also establish the prior RAM and retirement admissions before treating
the candidate as eligible. A successful terminal return does not grant a task
lease, allocate a frame, initialize workspace contents, or retain a frame.

The terminal checks the actual processor registers:

| Register | Required condition |
| --- | --- |
| RFLAGS | IF = 0 |
| CR0 | PE = 1, WP = 1, PG = 1 |
| CR4 | PAE = 1, LA57 = 0, PCIDE = 0, PGE = 0 |
| EFER | LME = 1, LMA = 1, NXE = 1 |
| CR3 | Exactly `root`, including all low bits |

There is no PCID-preserving or global-page shootdown claim. The terminal
reloads the admitted current root; it does not select a different address space.
The current guest cases dynamically exercise IF, PGE, WP, and NXE refusals.
They do not dynamically exercise each other mode-rejection branch, including
PCIDE or LA57 transitions.

## Complete preflight and installed mapping

The live root must contain the fixed original topology below. Indices are
64-bit words within the contiguous six-table extent. Only the Accessed bit may
be added to these six parent entries.

| Global word | Required child and flags before optional Accessed bit |
| --- | --- |
| 0 | `root + 4096`, flags `0x7` |
| 256 | `root + 4096`, flags `0x3` |
| 512 | `root + 8192`, flags `0x7` |
| 513 | `root + 16384`, flags `0x7` |
| 1027 | `root + 12288`, flags `0x7` |
| 2048 | `root + 20480`, flags `0x7` |

The terminal then examines **all 3,072 words** of live, before, and candidate
tables before any write. The live word must match the before word except for
permitted monotone hardware Accessed/Dirty additions. Existing A/D bits may not
be cleared. A nonpresent before word must match exactly, even when it contains
software bits. Dirty additions are accepted only for present PT leaves or
present PD entries whose PS bit is set; nonleaf directories admit Accessed only.

Before and candidate must match exactly outside words 1568 through 1823.
Loader words 1552 through 1556 and guard words 1567 and 1824 must remain zero.
Every workspace before word must be exactly zero. Every corresponding
candidate word must be exactly:

```text
(0x620000 + (word_index - 1568) * 4096) | 0x8000000000000003
```

Thus the permitted transition installs 256 4 KiB identity mappings over
`[0x620000, 0x720000)`: present, writable, supervisor-only, NX, and nonglobal.
The adjacent pages `[0x61f000, 0x620000)` and `[0x720000, 0x721000)` stay absent.
The terminal does not copy candidate words over the retained table entries and
therefore preserves live hardware A/D additions.

After the complete preflight, each workspace word is installed using
`x86.atomic.cmpxchg64(address, 0, wanted)`. Successful installation executes
`MFENCE`, writes the physical current CR3, and reads it back. It returns zero
only when that readback still equals the admitted root.

## Refusal, recovery and fail-stop

These status values belong to this terminal contract, not Linux errno.

| Status | Meaning and caller action |
| --- | --- |
| 0 | All 256 mappings installed and the current CR3 reloaded/read back; caller may continue its separate ownership/lease protocol. |
| 6 | Invalid extent, alias geometry, or processor mode; no terminal store. |
| 9 | Wrong current root, topology or live snapshot; or a CAS refusal after successful removal of the terminal's installed prefix. |
| 10 | Candidate, retired region, guard, or old workspace content is ineligible; no terminal store. |
| 16 | IF was set; no terminal store. |
| 13 | Incomplete rollback or unexpected CR3 readback; caller must stop and must not grant a lease or reuse affected state. |

A CAS refusal rolls back only the prefix that this invocation installed.
Rollback compares each prefix word with the exact desired word before replacing
it with zero, continues across the entire prefix, and reloads CR3 afterward.
It does not erase the interfering value at the failed installation slot.
Successful rollback restores the terminal's own contribution and still refuses
the operation. It is not a recovery protocol for arbitrary concurrent writers.

Rollback deliberately refuses to overwrite a prefix word if even its A/D bits
have changed. Such a change violates the exclusive, unused-workspace phase and
causes status 13. The original production object's mid-install interference,
successful rollback, and poisoned rollback branches have **not** been executed
in this campaign. Their code participates in the complete static stack proof;
that proof does not establish their dynamic behavior. The reports keep
`cas_interference_recovery_executed` and `poisoned_rollback_executed` false.

## Real guest qualification

The final R3 campaign ran 26 production cases on both PC and Q35 with one
`qemu64` CPU, TCG, and 64 MiB of RAM. It used the existing captured qualified
QEMU runtime and its unchanged validating wrapper. The wrapper source must
exactly match `tools/archive_qualified_qemu.py`; the binary SHA-256 remains
`d3c1a558ad220e77a4412048c8d96b44f8c2b41c7ad2a4ecfe522a4b122fe067`.
The wrapper validates its full captured loader/library/firmware manifest on
every invocation. No previous QEMU pin or existing fixture was relaxed.

| R3 observation | Count |
| --- | ---: |
| Production guest boots | 52 |
| Completed production terminal calls | 54 |
| Successful mapping guests | 14 |
| Refused production calls | 40 |
| Exact hardware-fault guests | 8 |
| Separate deletion-control guest boots | 4 |
| Native compiler invocations | 6 |

The repeated-installation case accounts for the two calls beyond the production
boot count. Successful mapping guests write and read all 1 MiB, including all
512 qwords of each of the 256 pages, using page-specific values. The observer
then checks hardware A/D additions on all 256 leaves. This is real guest memory
access, not a candidate-table count or an interpreter result.

The two guard tests provoke actual not-present page faults. The NX test fetches
instructions from the mapped workspace and requires error code 17. The user
test enters CPL3 with a TSS-backed kernel exception stack and requires a
supervisor-access page fault with error code 5. The handlers check exact CR2,
saved RIP, error code and code selector. Full before/candidate snapshots are
compared after every call; preflight refusals compare the complete live tables
with their saved image. Success cases verify all 3,072 live entries, preserving
retained entries and checking each installed leaf.

Refusal coverage includes a wrong live CR3 root, identical or partially
overlapping input extents, alignment and resident-extent failures, stale
snapshots, a forbidden change at the last table word, an invalid final workspace
leaf, a preexisting workspace mapping, a present guard, user or executable
workspace bits, IF/PGE/WP/NXE mode violations, nonpresent software entries with
spurious Accessed changes, and nonleaf directories with spurious Dirty changes.

Two independently compiled deletion controls must fail the real observer on
both machines: bypassing complete preflight is detected by the last-table-word
case; replacing the installation CAS desired value with zero is detected by
the normal mapping case. Their four boots are not included in production
success or call totals.

Every final ELF64 guest contains the complete production native `.text`
unchanged, within an allocated executable nonwritable ELF text section. The
complete ELF32 boot text is identical to the ELF64 text. The observer's final
`activation_call` is bound by its actual five-byte E8 relative encoding to the
linked native `f0`, with the exact return address. ELF section flags here are
link-artifact properties; they do not claim an independent read-only hardware
mapping for all bootstrap text.

## Stack proof and retained attempts

The existing `tools/check_disk_init_boot_stack.py` decoder first covers every
byte of the native text. A local adapter admits only the exact instruction
bytes `f0 48 0f b1 0a` and exact decoded operands
`lock cmpxchg QWORD PTR [rdx],rcx`, at the two proved `wa_install` and
`wa_rollback` sites. It models those instructions as stack-neutral while
retaining their original address, bytes, and length. It changes neither the
ELF nor the old analyzer. This is valid for that analyzer's stack-debt, RBP and
R12 abstraction; it does not model CAS memory, RAX, or flags semantics.

All 16 source functions are paired with all 16 actual internal machine entries,
and every source call sequence is checked against actual decoded CALL targets.
The export wrapper is the seventeenth proved function. The complete native
bound is `C = 4792` bytes, including the export wrapper. The unchanged reserve
rule gives `3 * (4792 + 8) + 4096 = 18496 <= 65536`. This qualifies the isolated
observer stack only; no default-runtime four-stack qualification is claimed.
The adapter tests reject altered widths, register destinations, stack-relative
memory, source registers, unknown encodings, and byte/decoder disagreement.

Retained attempts include the first two empty-output compiler failures, the
opcode and function-closure diagnostics that located a missing MFENCE effect
declaration, R2's successful system-QEMU campaign, and R3's successful fixed-QEMU
campaign. R2 remains a separate 48-production/4-control result; it is not
relabeled as using the fixed runtime. R3 retains all source inputs, command
receipts, stdout/stderr, both native compiler outputs, complete guest ELFs,
qualified-runtime manifest and report. Its saved replay checks 670 artifacts,
all source bindings, all guest records and complete native text, and recomputes
the complete stack bound. Saved replay executes no new guest.

The strengthened saved replay also binds each recorded QEMU executable and its
unique `-kernel` argument to that specific guest's original image receipt and
campaign directory. Substituting another image or executable while retaining
the same success/refusal marker is rejected; a duplicate `-kernel` argument is
also rejected. These evidence controls add no guest boots. Both the original
replay and the later strengthened replay remain separately retained.

## Reproduction

Use the repository's already validated kernel compiler directory and the
captured qualified QEMU runtime. Each output directory must be new. Preserve
the first failed attempt if a prerequisite or check fails.

```sh
python3 -B tests/test_guest_workspace_activation.py \
  --kernel-compiler-dir /absolute/path/to/kernel-compiler \
  --qemu-wrapper /absolute/path/to/qualified-qemu/runtime/run-qemu \
  --qemu-binary /absolute/path/to/qualified-qemu/runtime/usr/bin/qemu-system-x86_64 \
  --output /absolute/path/to/new-activation-evidence

python3 -B tests/default_task_workspace_activation_verify.py \
  --evidence /absolute/path/to/new-activation-evidence \
  --output /absolute/path/to/new-activation-replay.json
```

The verifier requires the current checked-out source inputs to equal the saved
inputs, and the decoder binary to match the recorded decoder. It validates the
saved fixed-QEMU campaign; it does not launch QEMU or reconstruct omitted
compiler/runtime binaries from their hashes. The report records all external
tool identities and keeps runtime integration, ownership, lease, physical
zeroing, SMP, and unexecuted rollback qualifications explicit.
