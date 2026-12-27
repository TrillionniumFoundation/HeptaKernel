# Native owner registration retirement v6

This additive experiment closes one metadata lifetime boundary after the real
v5 two-task interrupt lifecycle. Native HIA permanently exhausts the released
registration's shared lease epoch, tombstones the canonical registration, and
clears its saved-frame and stack-top roots. A valid retained registration copy
cannot acquire the exhausted epoch through the original owner API.

**The original task stacks remain permanently allocated.** This version does
not put them in the physical page owner's pool, scrub them, or authorize their
physical reuse. It does not promote the separate closed-caller stack-reclaim
v2 fixture into a default kernel result. General task destruction, allocator
placement, SMP grace periods, and full Linux acceptance remain open.

## Implemented operation

`src/x86_owner_registration_retire_v6.hepta` contains every one of the frozen
v4 provider's 38 original function bodies byte for byte, followed by three new
functions. `f38` is the only new export. The private helpers `f39` and `f40`
check/clear registration words and check the shared epoch/frame/generation cells.
The exported symbol is renamed to `hia_owner_registration_retire_v6` at link
time. Symbol renaming changes no native text bytes.

```text
f38(registration, expected_epoch, expected_generation, failure_sink, sidt_scratch)
    -> u64
```

This is a bounded operation for the existing fixed two-task owner geometry,
not a dynamic task registry API.

| Result | Meaning | Required caller behavior |
| --- | --- | --- |
| `0` | The shared epoch is exhausted, the registration is tombstoned, its remaining nine words and both canonical saved-frame slots are zero, generation remains 8, and quiet hardware/IDTR/routes pass the postchecks. | The metadata retirement is complete. Old task storage remains allocated. |
| `1` | Admission failed before this invocation sealed the epoch. | Preserve the registration, lease cell, and owner triad; do not infer reclamation permission. |
| `2` | A failure occurred after the epoch seal, including a failed clear or failed postcheck. | Quarantine this lifetime. Do not roll back the epoch, retry ownership operations, or reuse storage. |

The controlled partial-clear guest records its observed result and roots in
separate observer storage, then halts without another ownership call. It does
not continue the positive-case re-entry tests.

### Exact admitted state

The expected epoch must be **4** and the expected owner generation must be
**8**. Native code reads and checks the actual cells as well; caller arguments
alone cannot grant admission. These are the state reached after v5 has made
eight genuine owner publications, stopped the interrupt source, detached the
routes, performed the native nonreturning control-stack transfer, and released
the original held lease from 3 to 4.

The operation checks IF=0, the bounded/aligned CR3 geometry, the actual GS base,
the canonical registration address, the scratch address, and the sink's loaded
text range. It checks the complete live registration and exact old frame roots
before its first SIDT scratch write. The frozen native quiet predicate checks
the BSP/APIC state, masked/stopped timer, empty ISR/IRR banks, and masked legacy
PICs. The frozen SIDT helper observes the actual loaded IDTR; a mode-2 scan
checks all 256 gates against the sink. The GS dispatch cell must also contain
that sink. Logical roots are rechecked before sealing.

The fixture binds these addresses to its whole loaded image:

| Object | Offset from the aligned CR3/PML4 base |
| --- | ---: |
| IDT | 16384 |
| task0 stack top | 49296 |
| task1 stack top | 65696 |
| task0 saved-frame cell | 65880 |
| task1 saved-frame cell | 65888 |
| owner generation cell | 65896 |
| GS dispatch cell | 66008 |
| canonical 80-byte registration | 66104 |
| shared lease epoch | 66200 |
| independently owned SIDT scratch | 211296 |

The live owner triad is `(0, task1_top - 160, 8)`. The canonical registration
has its original live magic/version, exact pointers to the shared epoch and
triad, logical identities 0 and 1, and the exact two stack tops. No dynamic
pointer or arbitrary allocation is admitted by this version.

### Why an ordinary epoch increment is insufficient

The original v5 observer retains complete, valid byte copies of the live
registration. Each copy contains the same shared epoch pointer. Invalidating
only the canonical registration and advancing the epoch from 4 to another
ordinary even value would leave a copy capable of asking the original `f21`
lease API for that new value.

The new operation first performs an atomic compare-and-exchange from exactly
4 to **18446744073709551614 (`2^64 - 2`)**. This is the original lease API's
existing exhausted boundary. Original `f21` accepts expected epochs strictly
below that boundary. Original held-lease operations require an odd in-range
epoch; the exhausted value is even. Original initialization requires an epoch
of zero. Consequently there is no matching admissible token for this shared
lease cell, including when supplied through a retained valid registration.

This operation burns the rest of this registration's lease epoch domain. It
never resets the epoch or wraps it. It does not reset the separate owner
generation: the generation remains exactly 8 throughout. A future task lifetime
must obtain an independently initialized owner/lease allocation; reinitializing
this exhausted cell is outside this contract.

After sealing, native HIA changes the canonical live magic to the nonzero
`0x3652495445524b48` tombstone (`HKRETIR6` in little-endian bytes). The tombstone
fails the original live-header check and the original all-zero initialization
check. Exact compare-and-exchanges clear the running and parked saved-frame
slots and registration words 1 through 9. The latter include both stack-top
pointers and all pointers to lease/owner/frame cells. A failed exchange or
postcheck returns 2; no rollback path publishes an ordinary epoch again.

## Actual execution, including the old lifecycle

The caller is derived from the frozen v5 assembly with one explicit branch
after its terminal completion byte, plus appended code and observer storage.
Every other original caller source byte remains unchanged. The candidate uses
all four complete native providers: scheduler, RF IRQ/IRET, restore-frame, and
the extended owner provider. The RF IRQ and restore providers retain their
previous exact whole-object identities.

The frozen v5 layout reader originally scanned private instructions up to its
first wrapper. Appending new private functions necessarily moves that boundary.
The v6 adapter passes that reader the actual decoded original private core and
actual wrapper instructions, excluding only the appended private-code interval.
It fabricates no instruction or export. The complete owner object is still
bound independently to both linked ELF forms and the loaded physical image.

The owner core's first **113865 bytes** remain exactly the frozen v4 core,
SHA-256 `f22a57db22be1018f6a5c7db9d3bde158e697a39509e09b4fa89afa0106b597c`.
The normal v6 unrenamed compiler output is 136392 bytes, SHA-256
`6c34b1b7d058f1be7e34a8f16efa64cb6b44d12a5c73288e83d1910fc1434477`.
Its 135272-byte native text has SHA-256
`c83bf03fa95789c3bd02afc27c32415f4b23ea4029426189ac1d73b4cb1ce772`.

The trace reader partitions only at the actual new terminal entry. The entire
preceding trace is supplied unchanged to the frozen v5 execution reader. That
reader still verifies eight genuine hardware IRQs, all original owner calls,
the original native EOI/IRET behavior, quiesce/refusal controls, actual SIDT and
route-detachment controls, and the native restore-frame control-stack handoff.
New execution does not substitute host-generated state for those events.

In the registration phase, each assembly CALL has an explicit observable
branch boundary. The reader checks its actual full-width argument registers,
the exact direct public target, the native `f38` body entry when applicable,
the exact return value, call-stack geometry, callee-preserved registers, loaded
IDTR, and control state. No interrupt or exception may occur in this phase.
Every observed record, including internal original native helper boundaries,
belongs to a checked transaction; bound zero-credit TCG retry notifications
remain accounted for.

## PC and Q35 cases

The release campaign builds three cases and boots each once on PC and Q35:

| Case | Native registration phase | Required final state |
| --- | --- | --- |
| `native` | 45 checked native calls: five admission refusals, one successful retirement, 35 original ownership-entry refusals, one duplicate-retirement refusal, and three ordinary predicates. | Exhausted shared epoch, canonical tombstone with nine zero words, both frame slots zero, generation 8. |
| `wrong-generation` | The five common admission controls, then a main retirement call with generation 7. | Result 1; exact original registration, epoch 4, and original triad remain. |
| `partial-clear` | The five common admission controls, then the native provider with one changed parked-slot expected address. | Result 2 after sealing/tombstoning; the parked root and registration tail remain, epoch stays exhausted, and the guest quarantines. |

The partial-clear source control changes only the expected parked-frame offset
from 65536 to 65544 in the native CAS. The actual parked root retains the correct
address. This causes a real failed native compare-and-exchange after the lease
has been sealed. The full mutant object is pinned separately at
`c2ffbe8852a52552816f5ceec9a414d46b0f84585ad8347fbc553148a4dfd600`.
It does not earn successful-retirement credit.

Every original public export is actually called in the positive fixture. The
ownership tests cover initialization of the tombstone, initialization through
a valid retained copy, and initialization of a fresh zero record that points to
the exhausted shared cell; acquisition/release through both original and copied
records at ordinary, exhausted, last-odd, zero, and wrapping boundary arguments;
legacy/leased capture; mutation and selection; raw park/take/transfer/publication
and selection; terminal release; source quiesce; and route detachment with and
without the SIDT guard. The new retire operation is also called again and must
refuse.

The three ordinary predicates are deliberately distinguished from lease grants:
`f27` still validates each permanent old raw frame, returning 1; `f29` still
recognizes the quiet hardware, returning 0. A valid frame is not an ownership
capability. This test expressly prevents a claim that retirement erases every
physical byte or makes arbitrary privileged restoration impossible.

## Physical evidence and unrelated bytes

Before invoking the new operation, the observer copies the entire 236064-byte original BSS
prefix to appended, nonoverlapping observation storage. After each checked
native call it copies the canonical 80-byte registration, 8-byte epoch,
24-byte triad, and complete 16-byte SIDT scratch. These copies are observations
made by guest instructions, not substitute input to the native operation.

The independent reader checks the final physical image and full BSS obtained
from a stopped VM through QMP. It compares every byte of the original BSS
prefix with the genuine pre-retirement copy. Only the explicitly declared roots
and the active control-stack interior may differ. The registration/epoch/triad
are then checked against their exact case-specific values. Control-stack guards
remain checked. Neither old task allocation is exempted.

This accounts for 170424 unrelated original bytes outside the explicitly checked
root fields and active control-stack interior. Both complete 16392-byte old task allocations remain identical to the v5
post-handoff observations. Their final 160-byte frames must match the last
actual hardware IRQ records. The v5 native restore's eight precise old-stack
writes, including both retained CALL return addresses, are still checked against
the original pre-call snapshot. The old registration copies, all unrelated
owner fields, IDT routes, page tables, source-control observations, task progress,
and guards remain unchanged. Fresh initialization and capture-output buffers
must remain all zero after refused old API calls.

Physical loaded text is checked against the complete linked sections, including
all four native providers. Saved verification also **reassembles the exact case
caller, relinks all four complete native objects, and reconverts the resulting
ELF** with retained absolute tool paths. It compares all three output files
byte for byte. This avoids treating source provenance and an independently
modified observer object as equivalent evidence.

All native compiler attempts are recorded before their result is admitted.
Failures retain source, output, stderr, command, and a failure report. The final
aggregate changes to PASS only inside a failure handler that includes saved
verification; an exception in that verification persists FAIL. Provider roles,
input bytes, compiler identities, repeat objects, symbol aliases, case artifact
paths, and machine assignments are checked independently. A raw QMP wire record
must agree with its parsed journal, ordered request/reply IDs, pause chronology,
CPU/status observations, physical dump requests and files, and empty control
acknowledgements. These are retained measurements and replay checks, not signed
attestation.

## Validation and retained failures

The accepted full campaign uses **14 actual native compiler processes**:
two repetitions for each of the scheduler, restore, RF IRQ, and frozen v4 owner
providers, plus two repetitions for each of the three new cases. It performs
**six actual guest boots**, with eight original hardware IRQs per boot. The
registration phase accounts for 114 actual public native calls across those
boots. Of 38 actual `f38` invocations, two complete retirement, two return the
injected partial-clear quarantine status, and 34 refuse admission. There are
two successful metadata retirements; there is zero physical-stack-reclamation
credit.

The retained-data controls run 18 test methods with zero skips. They replay all
six physical/trace results and check freshly rehashed corruptions involving
resurrected frame/registration roots, reopened epochs, generation reset/change,
changed immediate stale-admission observations, unrelated bytes, old return
records, partially cleared state, output buffers, loaded native text, forged
clone reacquisition returns, omitted native body execution, nonempty QMP control
replies, and Boolean response IDs. They also check source/caller preservation,
all public-entry coverage, explicit quarantine fixture behavior, failed compiler
receipt retention, and final verification failure persistence. These controls
earn no additional native compiler or guest execution credit.

A separate saved-report replay runs zero HIA compilers and zero guests. It runs
three assembler invocations, three links, and three ELF conversions to reproduce
the images, then rechecks the saved measurements.

Earlier experiments remain retained and receive no accepted campaign credit:

- r1 retained ten successful native compilations and failed before boot because
  its assembly used a difference between two different sections. The observer
  now computes that observation length from actual loaded addresses.
- r2 retained ten successful native compilations and failed before boot because
  the unadapted old layout scan included newly appended private functions.
  Its new, explicitly bounded compatibility view excludes that appended range.
- r3 passed a single PC boot and 42 registration-phase calls before the three
  ordinary predicate controls and final provenance/reproduction checks were
  added. It is diagnostic evidence only.
- r4 passed the full six-boot campaign and all 18 controls. The release rerun
  additionally corrects the refusal counter to include the actual duplicate
  retirement refusal; original native source and provider bytes are unchanged.

## Reproduction

The source and fixture are already generated and checked in. Run the campaign
from a complete repository checkout with a validated base native compiler,
validated RF native compiler, and the captured pinned QEMU runtime:

```sh
python3 -I -S -B tests/test_x86_owner_registration_retire_qemu_v6.py \
  --compiler-dir /path/to/base-kernel-compiler \
  --rf-compiler-dir /path/to/rf-kernel-compiler \
  --qemu-runtime /path/to/qualified-qemu/runtime \
  --output /new/output/registration-v6
```

Each output directory must be new. Keep temporary build storage on a filesystem
with sufficient quota; this experiment used a private `/home/qq` output tree
because the remote account's `/tmp` quota was exhausted.

To replay a saved report in its retained execution environment:

```sh
python3 -I -S -B tests/test_x86_owner_registration_retire_qemu_v6.py \
  --verify-report /retained/output/registration-v6/report.json
```

Run the local retained-evidence controls against the committed archive:

```sh
python3 -I -S -B tests/test_x86_owner_registration_retire_v6.py
```

`HEPTAKERNEL_REGISTRATION_V6_EVIDENCE` can instead name an archive or a retained
campaign root containing `repo/` and `run/`. The archive checks the exact current
source closure before accepting the retained results. It does not require or
execute QEMU or either native compiler for these local controls.

This experiment freshly rebuilt the RF compiler from the clean locked upstream
commit `565ee9bb13c06e6aaf748611747617379b76c4c2`, using the existing base compiler
and unchanged overlay. It matched the RF lock, including all three native image
generations and two empty-PATH rebuilds. This bootstrap is separate from the 14
subject/compiler executions above. Base compiler SHA-256 is
`b19fe9a9388a8f1fee38dda4549a7728ec88265d6cc51a571737afeb7e190a78`;
RF compiler SHA-256 is
`79002b59b2fc6ad16a2a3a450935f9b3e70c1648df6549a88c391bca3cbf50cd`.

## Remaining lifecycle boundaries

The closed premise set remains one BSP, IF=0 during terminal work, no DMA/NMI or
SMP observer of these allocations, owned mapped scratch, the fixed whole linked
image, and cooperative callers that honor exhausted leases and quarantine.
Privileged code that rewrites owner cells or restores an arbitrary retained raw
frame is outside that contract; the original frame predicate's positive results
make that limitation explicit.

The original task stack allocations have no new physical-page-owner provenance
in this version. Connecting this real IRQ lifecycle to the recycler still
requires actual stack placement in an admitted page-owner allocation, precise
allocator generations and extents for each task, and retirement of every live
continuation/reference before any page enters a reuse path. The saved frame
bytes, diagnostic copies, and old CALL records remain in permanent storage here.
General concurrent task creation/destruction, external references, other CPUs,
interrupt routing outside this fixed image, and production scheduler integration
need their own implementation and executable qualification. None is marked
closed by these results.
