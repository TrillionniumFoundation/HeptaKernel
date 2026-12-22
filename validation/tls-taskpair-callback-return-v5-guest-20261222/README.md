# V5 actual callback observation and selected pending-syscall completion

This package retains the complete qualified **seven-case, two-board** V5
guest campaign. All fourteen actual QEMU executions passed on PC and Q35,
and the unchanged saved verifier passed again without executing a new guest.
The version-specific Make targets and full reproduction procedure are in
[the V5 guest document](../../docs/native-tls-taskpair-callback-return-v5-guest-20261222.md).

The new callback path binds the entered task's real runtime/captured-frame
roots at SYSCALL entry, invokes the original HIA callback-observe owner,
and completes the selected task's pending syscall through the additive
native RETURN coordinator. The child first-launch path uses the original
selected-frame gate. The parent's real `wait4` remains pending while every
subsequent PIT interrupt retains the child without altering either runtime.

**Default runtime integration remains false. Full Linux acceptance remains
HOLD.** The complete real syscall bridge, FD cleanup and the coordinator's
post-bridge COMPLETE export are not exercised by this guest.

## Formal execution evidence

| Evidence domain | Boots | Actual callback observations | Accepted selected completions | Rejected completions | Hardware IRQs | Retained-current IRQ returns |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Positive cases | 8 | 128 | 120 | 0 | 76 | 68 |
| Separate controls | 6 | 96 | 90 | 6 | 18 | 12 |

The four positive cases are completion, repeated retention, counter wrap,
and direction flags, each on both boards. The three controls are duplicate
return, initial entry and ordinary completion attempted from an IRQ, also
on both boards. Each control obtains one actual full-u64 `-5` refusal and
then finishes the fixed valid campaign. Controls receive zero positive
behavior credit. No IRQ task-to-task transfer is credited in this retained
current-task campaign.

Each positive boot performs sixteen genuine original callback observations
and fifteen accepted selected completions. With zero initial counters the
parent ends at observed/completed 8/7, phase 12, and the child at 8/8,
phase 11. The wrap case starts counters at `UINT64_MAX`; operation counts
are unchanged but final stored words are observed 7/7 and completed 6/7.
The original modulo-64-bit pending relation is preserved.

Every callback stage compares all 1,280 bytes of both runtime roots,
captured slots and guards. All IRQ before/after observations and the final
allocation are also compared in full. The retained predecessor observer
continues to check every original root/frame, all private user and TLS pages,
all 5,120 page-table entries, native subject text and relevant CPU traces.

The formal native subject is 24 complete qualified objects and 355,230 linked
text bytes: fourteen typed objects with 66 ABI records and 26 declared rel32
calls, plus ten architectural terminals. The guest runner reuses these exact
producer objects and compiles no replacement subject. Seven image builds
each compile and evaluate one ordinary admission gate. Prerequisite builds
retain their own original accounting domains.

The fourteen complete frame captures total 22,992,056 bytes. Independent
review checks all 24 complete object texts and metadata in both ELF forms
of all seven images, for 336 complete object bindings. The original verifier
reports 168 image/object bindings, with both forms checked within each image.
All allocated/loadable image bytes and assembler transport are bound.

| Entry/path | Maximum stack bytes | Required bytes | Unchanged capacity |
| --- | ---: | ---: | ---: |
| Boot | 8,928 | 30,880 | 65,536 |
| SYSCALL, all cases | 16,816 | 54,544 | 262,144 |
| Positive IRQs and duplicate/initial controls | 13,520 | 44,656 | 262,144 |
| Deliberate IRQ completion control | 15,520 | 50,656 | 262,144 |

Required bytes are `3 * maximum + 4096`. The fault stack remains 16,384
bytes; fault recovery is not qualified here.

## Retained files and independent checks

The authoritative complete report is retained at
`formal/guest-r1/report.json` inside the archive. Its recorded original
location is `/home/agent/heptakernel-callback-return-v5-637657-r1/report.json`.
It names 355 frozen source files totaling 7,061,210 bytes. All current and
frozen copies were compared exactly before packaging.

The independent full-matrix review is retained under `reviews/` with its
complete scripts, stdout/stderr and command metadata in
`reviews/independent-work/`. It checks all fourteen actual snapshots and
traces, exact qualified typed-role/raw-terminal order, all producer bytes,
and physical supervisor mappings for the new callback roots under both CR3s.
Those mappings overlap no private user page. Sixteen additional formal saved
mutations are refused, covering each control's full-width error and both
counter-wrap captures.

The first successful PC preflight and its independent review are retained
separately. That one boot executed sixteen observations, fifteen completions,
three IRQs and two retained returns. It receives no formal matrix credit.
Its review refused 69 saved snapshot mutations, two actual-IRQ trace
mutations, and nine object/producer mutations. All independent reviews and
saved Make verification execute zero new compilers, native subjects or guests.

Historical preflights are preserved without being counted as passed guests:

1. R1 stopped at the original binder's fixed eleven-typed-object boundary.
2. R2 stopped because the new binder initially selected an ELF parser without
   the required ABI-record data.
3. R3 stopped when the unchanged stack analyzer refused a new helper's R12 use.
4. R4 passed after the new binder used the rich parser and the new helpers
   preserved RBX. Original binders and stack checks remain unchanged.

No guest executed in R1–R3. The review history also retains its initial
diagnostic: a saved trace mutation first targeted a BIOS SMM CR3 occurrence
outside the qualified PIT interval. The corrected reviewer targets the
first actual hardware `INT 0x20` and refuses the mutations. This changed
only the reviewer, with no subject, fixture, observer or report edits.

## Archive and readback

| Item | Value |
| --- | --- |
| Archive | `native-guest-raw.tar.xz` |
| Compressed bytes | 5,934,148 |
| Complete regular-file members | 6,439 |
| Uncompressed payload bytes | 193,362,780 |
| SHA-256 | `4df4ade7b728e99b9a651749700e0c47f6579e4208b6136f342d7f9628b2cf5d` |
| Git blob identity | `b1a21fee8a664b0d981550b6bd1ce290b1ff0063` |

`archive-members.json` records every member's original path, size, mode and
SHA-256. `archive-readback.json` records a complete readback of every member;
all bytes, sizes and modes match, with no unexpected members or lossy
payload removal. `summary.json` separates formal positive behavior,
controls, preflight evidence, saved replay and earlier producer domains.

The archive includes the complete formal run, all eight direct prerequisite
report directories, their complete transitive TLS producer directories,
all four preflight directories, both independent review reports and work,
source/Make saved gate logs, the packaging script, and exact copies of the
seven delivery source/Make/document files. The same producer files can
appear in different frozen input domains; their original identities remain
unchanged.

`source-manifest.json` preserves the original 355-file guest inventory and
all original copied-input identities. Its separate delivery-source section
records the seven source/Make/document paths in this publication. It does
not retroactively add delivery metadata to the frozen native/guest report.
The final Makefile change appends one include to a freshly read remote
Makefile and preserves concurrent includes.

List or extract the complete retained artifact with standard tools:

```sh
xz --test native-guest-raw.tar.xz
tar -tJf native-guest-raw.tar.xz
mkdir /absolute/new/evidence
tar -xJf native-guest-raw.tar.xz -C /absolute/new/evidence
```

Extraction does not rewrite the reports' recorded absolute paths. Saved
verification requires those exact qualified paths and tools to be available;
restore them with their recorded identities or perform a fresh qualified
build using the reproduction instructions. Do not edit old report paths or
replace identities to reinterpret a different build as the original run.
Compiler installations, QEMU and system tools remain explicit external
prerequisites with identities retained in the reports. QEMU remains pinned
to SHA-256 `d3c1a558ad220e77a4412048c8d96b44f8c2b41c7ad2a4ecfe522a4b122fe067`.

## Reproduction and remaining scope

The Make fragment exposes a deterministic source check, a complete actual
seven-case/two-board campaign, a saved-only verifier, and an ordered combined
target. The actual campaign requires all eight qualified predecessor/native
report paths and explicit QEMU wrapper/binary paths. It forwards no case or
board subsets. Compiler recovery and native prerequisite builds remain
separate steps. See the linked document for the complete invocation.

The roots are fixed loader-owned allocations. General physical task leases,
dual-context admission, the complete syscall bridge, actual FD cleanup,
child exit and wait completion/wake/reap, and default boot/callback wiring
remain separate integration work. SMP, migration, nested interrupt/NMI and
FP/SIMD transfer are outside this single-CPU fixed guest. No whole-Linux
completion claim or syscall coverage promotion is made by this package.
