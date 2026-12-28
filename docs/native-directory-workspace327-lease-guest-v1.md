# Executed dual-root 327-page workspace lease

This isolated Multiboot guest closes the missing **privileged execution** check
for the existing owner-v2 alias retirement, 327-page activation and lease HIA
objects. PC and Q35 both execute the original 13 ordinary objects and 3 Kernel
objects. The guest constructs its authority from the actual boot information,
selects each real CR3, removes each root's five loader aliases, activates the
same 327 physical workspace pages in both roots, and exercises initialization,
acquire, check and release against the actual atomic lease state.

The accepted run is `heptakernel-directory327-lease-guest-r5-18a52f4e35ce`.
Its ELF64 SHA-256 is
`4d16095970a4ac541eb360efdd23687b84592b1151e7866a3cfa26c3d2ef9eb9`;
its Multiboot ELF32 SHA-256 is
`068dee465f4cd6e5228ed67e5753bdf12eac371e74de06eae7820b3702262d18`.
The entire `.text` is equal in the two representations and in the final guest
physical-memory capture. Segment loading may set the accessed bit in the
three live GDT descriptors; the observer permits exactly those bits in
`.rodata` and compares every other byte.

## What actually runs

The bootstrap and C file are explicitly **non-HIA transport and observations**.
They do not implement any admission, allocator, owner, paging, retirement,
activation or lease provider. No HIA body or original lock was changed.

1. The original `native_disk_boot_memory` reads QEMU's actual Multiboot low
   memory and the disjoint metadata window. Its request retains the actual
   EAX magic, EBX information pointer, image start and resident end.
2. Original pool-pair init and validate allocate both `HKDDOM01` domains through
   the original PMM discovery and page providers. Both owner-v2 books and
   initial six-table images are then produced by their actual HIA entries.
   The workspace is below the pool's permanent `0xc01000` prefix reservation;
   the allocated task frames are in the two original disjoint task windows.
3. Original RAM admission qualifies the complete workspace reservation before
   the transport dirties the workspace for the initialization test. The HIA
   claim clears all 1,339,392 physical bytes, including the 3,200-byte tail.
   A repeat claim returns `-16`; it does not establish another lifetime.
4. Original mapping prepare/check and retirement check qualify the complete
   boot, RAM, domain, owner and initial-table records. Their returned records
   are retained. No Python-generated page table or claim is supplied to QEMU.
5. Each native initial table is selected as **actual CR3**. Reads through all
   six domain virtual mappings and five loader aliases verify their real
   backing frames before retirement. Kernel alias retirement removes its five
   live loader PTEs. All ten removed aliases subsequently fault on hardware.
6. Both actual retired tables are captured into the ordinary phase-1 input.
   Original retirement prepare/validate produce the two protected activation
   proposals. After exact copies into separately owned, page-aligned storage,
   Kernel activation installs each actual root's 327 workspace PTEs. The whole
   payload remains zero in both roots. Each root then produces real lower
   guard, upper guard and NX-fetch page faults.
7. The transport fills a deterministic pattern through all workspace bytes,
   including the rounded tail. The original lease handles 29 operations.
   The complete payload is checked after every lease call and once at the end.

Each accepted guest executes 50 top-level HIA calls, including 29 lease calls
(12 successful operations and 17 refusals), and 16 intentional hardware page
faults. These are call observations in the image-bound transport. The separate
20 pool-provider relations are independent model checks of the captured
metadata; they are not an instruction trace claiming an observed inner-call
counter.

The successful lease lifetimes are:

| Active root | Free token | Held token | Released free token |
| --- | ---: | ---: | ---: |
| Root 0 | 0 | 1 | 4 |
| Root 1 | 4 | 7 | 8 |
| Root 0 | 8 | 9 | 12 |
| Root 1 | 12 | 15 | 16 |

Refusals cover an uninitialized state, invalid initialization expectation,
reinitialization, invalid operation, stale CAS expectation, another root's
held token, changed inactive-root reference, changed claim header, bootstrap
CR3 instead of either qualified root, IF set, CR0.WP clear, exhausted free
sequence and a misaligned free token. Every refusal preserves all 256 lease
state bytes. The complete before/after state, actual CR3, CR0, CR4, EFER and
RFLAGS are retained for every call.

## Physical observations and independent replay

After the guest reports completion and halts, QMP stops the CPU and saves
physical addresses `0..0x768000`, plus all twelve PMM task frames. The host
observer reads those captures. It does not invoke any privileged object.
The checks include:

- The actual Multiboot information, original boot receipt and both canonical
  memory-map copies; seven map rows occur in these two 128 MiB machines.
- The complete pool pair and work buffer, both owner books, all original
  paging images, RAM admission/claim record, mapping record, phase snapshot
  and complete retirement proposal, using the independent existing byte
  relations.
- All 6,144 live table words against their protected references, permitting
  only the original monotone hardware A/D additions. A separate four-level
  walk checks every workspace page, both guards and every retired loader alias.
- All 1,339,392 payload bytes and every byte of all twelve physical task frames.
- Each expected page fault's actual CR2, error code, instruction address and
  CR3. Guard and retired-alias reads are nonpresent faults; NX fetches have
  error code 17.
- Every lease operation against the independent lease relation using the
  recorded hardware state, whole before/after state and actual table captures.

The accepted root addresses are `0x475000` and `0x47c000`; the resident end is
`0x5d2000`, below the original strict `0x5de000` limit. The final live CR3 is
root 1 and the final retained token is the free generation 16.

## Original gate, full object bytes and complete caller stack

The preceding adoption builder compiles all sixteen HIA objects twice with
empty `PATH`, qualifies the four original compiler profiles, runs the original
capacity-24 ordinary gate, and analyzes all 21 ordinary exports. Its graph has
13 objects, 33 ABI records and 13 rel32 import edges. Kernel objects are never
loaded into a host process.

The guest link retains every complete ordinary and Kernel text section.
Only the thirteen admitted ordinary rel32 sites and ordinary executable link
relocations are resolved. The original ordinary ABI sections remain intact.
The transport is also compiled twice, and both complete ELF64 links agree.

The original stack analyzer still handles all HIA paths. A separate,
fail-closed transport analyzer handles the observed C frames, saved slots,
direct calls and individual function extents; it does not broaden the HIA
analyzer. The one deliberate indirect NX fetch has a separately bounded
hardware-fault path. The complete call from the original 64 KiB boot stack
requires **20,080 bytes**, including the bootstrap return address. Applying
the original three-times capacity rule plus its 4,096-byte reserve requires
**64,336 / 65,536 bytes**, leaving 1,200 bytes. The old standalone 63,808-byte
bound is not reused as a caller proof.

## Counterexamples and preservation of failed attempts

The separate controls recompile two deliberately wrong Kernel lease sources:
collapsing both domains to the same owner bits, and advancing the free
generation by eight instead of four. Both controls run on PC and Q35; the
production guest must stop at public call 38 or 43 respectively. These are
control-only artifacts and never replace the original source or accepted
executable. Saved physical-capture controls independently corrupt the tail,
last workspace leaf, retired alias, claim, event CR3/result, fault address,
final token, user frame mapping and protected reference.

Earlier runs remain visible. Runs 1 and 2 stopped before guest execution at
ELF32 decoding and transport stack handling. Run 3 completed its PC guest but
its physical dump command was rejected because the HMP filename lacked
quotes. Run 4 completed and captured its PC guest but the observer initially
omitted the hardware GDT accessed-bit rule. Subsequent observer diagnostics
also corrected the canonical boot-map offset to the existing contract's 3800
and 6896. These runs retain their original reports, inputs and observations;
none is relabeled as the accepted run.

## Reproduce

Create fresh output directories. The ordinary adoption report can be rebuilt
with the existing builder before invoking the guest:

```sh
python3 -I -S -B tests/directory_workspace327_owner_v2_adoption_build.py \
  --core-compiler /workspace/repos/heptakernel-toolchain13-18a52f4e35ce/profiles/core/native-compiler-rebuilt-2 \
  --views-compiler-dir /workspace/repos/heptakernel-toolchain13-18a52f4e35ce/profiles/views \
  --disjoint-compiler-dir /workspace/repos/heptakernel-toolchain13-18a52f4e35ce/profiles/disjoint \
  --kernel-compiler-dir /workspace/repos/heptakernel-toolchain13-18a52f4e35ce/profiles/kernel \
  --output /workspace/repos/directory327-adoption-fresh

python3 -I -S -B tests/test_directory_workspace327_lease_guest_v1.py \
  --build-report /workspace/repos/directory327-adoption-fresh/report.json \
  --qemu /workspace/repos/heptakernel-qemu-18a52f4e35ce/runtime/run-qemu \
  --output /workspace/repos/directory327-lease-guest-fresh

python3 -I -S -B tests/test_directory_workspace327_lease_guest_v1.py \
  --verify-report /workspace/repos/directory327-lease-guest-fresh/report.json

python3 -I -S -B tests/test_directory_workspace327_lease_guest_v1_controls.py \
  --report /workspace/repos/directory327-lease-guest-fresh/report.json \
  --output /workspace/repos/directory327-lease-controls-fresh
```

Saved replay creates no compiler, native subject or QEMU process. It binds the
current source closure, captured input copies, original adoption qualification,
whole object/executable bytes, complete stack analysis and every physical
observation. It does run the captured disassembler for the static stack check.

## Remaining integration boundary

This guest proves the isolated, exclusive-BSP transition chain. It does not
select this caller in the default disk-init runtime, migrate the default
legacy task-domain path, prove system-wide workspace lifetimes, add SMP/NMI
synchronization, exercise a ring-3 supervisor-page fault, or close Linux's full
compatibility target. The non-HIA transport is a qualified fixture, not a new
claim that the default kernel has been entirely rewritten in HIA.

Default adoption still requires the actual runtime to construct and retain
both owner-v2 domain roots, their immutable reference storage, the original
claim lifetime and the corresponding caller stack/layout proof. The default
runtime's four stack obligations are not satisfied by this isolated 64 KiB
stack. The machine-readable contract therefore keeps
`default_runtime_adopted=false` and `full_linux_acceptance=HOLD`.
