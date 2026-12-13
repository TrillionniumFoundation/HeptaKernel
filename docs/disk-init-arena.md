# Bounded disk-init kernel arena

The disk-init production image uses the `disk-init-arena-v1` resource profile.
It moves the fixed virtio DMA and device context within the existing supervisor
identity mapping, raises the linked-kernel ceiling, and places the writable
kernel segment at or above 4 MiB. Actual PC and Q35 executions therefore use
kernel stacks, page tables, descriptor storage, and owned contexts above the
previous boundary.

This closes the old fixed 4 MiB resource-layout growth blocker for this bounded
image. It does not provide an unbounded kernel arena, arbitrary physical
placement, general memory management, or full Linux acceptance. The full Linux
acceptance state remains **HOLD**.

## Physical layout

All intervals in this document are half open. A reservation includes the
resource and its guards; the resource itself occupies the smaller indicated
extent.

| Resource | Address or interval | Rule |
| --- | --- | --- |
| Kernel start | `0x100000` | Unchanged |
| Writable segment floor | `0x400000` | `MAX(ALIGN(4096), 0x400000)` |
| Kernel resource ceiling | `0x5df000` | Production `__kernel_end` must be strictly below this value |
| DMA reservation | `[0x5df000, 0x5ea000)` | Kernel and other resources must remain disjoint |
| DMA storage | `[0x5e0000, 0x5e9000)` | Original queue, header, payload, status offsets retained |
| Device-context reservation | `[0x5ef000, 0x5f1000)` | Original guard sizes retained |
| Device context | `[0x5f0000, 0x5f0100)` | Original 256-byte extent |
| Identity mapping unaffected by user publication | `[0, 0x600000)` | Kernel and device roots remain below its exclusive end |
| Legacy user virtual window | `[0x600000, 0x602000)` | Unchanged |
| Supervisor loader alias | `[0x610000, 0x616000)` | Unchanged; retired by the existing native owner |
| Disk snapshot reservation | `[0x7ff000, 0xc01000)` | Unchanged |
| Disk snapshot | `[0x800000, 0xc00000)` | Unchanged |
| PMM allocation window | `[0xc01000, 0x4000000)` | Unchanged |
| Permanent PMM excluded prefix | `[0, 0xc01000)` | Unchanged |

The ceiling grows from `0x3ff000` to `0x5df000`, an increase of 1,966,080 bytes.
Some individual source contracts accept an end equal to the resource ceiling.
The final image verifier applies the stricter `< 0x5df000` rule so that the
loader's additional metadata interval remains nonempty.

Relocation stays below 6 MiB because the user-memory publisher replaces the
identity PDE covering `[0x600000, 0x800000)`. Putting DMA inside that interval
would require a separate mapping design. The new layout preserves the legacy
user window and the disk snapshot instead of consuming either reservation.
It also leaves every page of the PMM allocation window available under the
same firmware and module-admission rules.

The r4 image ends at `0x4ce000`, leaving 1,118,208 bytes before the DMA guard.
The published positional-iovec parent ended at `0x3dc000`, leaving 143,360
bytes under its old ceiling. These are image-specific measurements, not a
promise about future image sizes.

## Profile and compiler boundaries

The shared ext2 syscall, bridge, and disk-exec builders retain
`legacy-fixed-v1` as their default profile. The disk-init memory builder
explicitly selects `disk-init-arena-v1` before compilation and sealing.
Profile selection is passed through arguments and receipts; it is not a
mutable module-global switch or a post-link object replacement.

Four disk-init terminal variants preserve the original exported symbols:

- `disk_init_syscall_gs.hepta` admits descriptor and stack geometry below the
  new kernel ceiling.
- `disk_init_syscall_setup.hepta` admits the high GDT extent and corresponding
  high-alias LSTAR target extent.
- `disk_init_virtio_blk_snapshot.hepta` and
  `disk_init_virtio_blk_access.hepta` use the relocated DMA and device context.

The original shared GS, syscall-setup, snapshot, and device-access sources are
unchanged. This distinction matters because the legacy boot fixture maps
`[0x400000, 0x600000)` as user-accessible memory, while the disk-init image
keeps its active roots in supervisor mappings. The old shared GS gate must
not silently acquire the new admission range. The independent
`x86_syscall_stack_admit` contract and its old boundary remain unchanged.

Three further disk-init variants cover PMM coordination, anonymous-page
publication, and page zeroing. The original owners and original anonymous
privileged ABI remain byte-identical for the existing compiler-qualification
fixtures. The existing VM-view and user-view compiler validators, their locks,
and their 48- and 53-input qualification sets remain unchanged and pass their
original checks.

`compatibility/disk-init-resource-layout-abi.json` records 18 logical source
derivations and 70 exact literal replacements against the published parent.
Each selected source is hash-bound, the replacements reverse to the complete
predecessor source, and both predecessor SHA-256 and Git blob identity are
checked. The independently saved proof additionally checks that every actual
literal suffix contains only one `value` key, contains no duplicate keys, and
is reproduced by replacing exactly its integer text. This is a finite proof
about the frozen candidate; it is not a claim about every hypothetical future
manifest accepted by a general parser.

Only four specifically named queue-PFN literals change from 1024 to 1504.
Queue size, reset-poll count, and page-directory array ordinals that also use
the integer 1024 retain their original meanings and values. A separate
finite review scanned all 77 actual compiled sources and their bound objects
for residual old-address literals. It does not claim to prove all possible
computed values.

## Build and cache requirements

The resource-profile receipt accompanies the generic terminal builder and
every aggregate disk-init report. Verification requires the selected source
set, exact source derivations, actual GS/setup/snapshot source-to-object
bindings, and equality with the immediate parent's profile receipt.

The final builder requires the arena profile, the complete resource source
closure, disjoint reservations, the high writable segment, and active root
extents. The cache wrapper invokes the current builder's verification path
before reuse. A stale legacy receipt, missing selected source, mixed terminal
source, or old resource geometry cannot be accepted as a current arena build.
The arena is the fixed production selection rather than a new optional cache
profile flag.

The 65,536-byte boot-stack reservation and mandatory machine-code stack proof
are unchanged. On this image the synchronous bound is 20,032 bytes and the
required capacity, including the existing allowances, is 64,192 bytes. The
proof remains mandatory during the build and cache readback.

After configuring the qualified compilers and QEMU as described in the build
documentation, the focused targets are:

```sh
make disk-init-runtime
make test-disk-init-resource-layout
make test-disk-init-arena-entry
make test-disk-init-boot-stack
```

The existing cache, boot, PMM, anonymous-memory, mprotect, usercopy, and
positional-iovec targets continue to exercise the same production image.

## Qualification of the frozen r4 image

The complete commands, input snapshots, native objects, images, external
observations, reports, archive indexes, and independent reviews are retained
under `validation/disk-init-arena/`. The authoritative image SHA-256 is
`cd24cfff636c2a0523572eae3bed6237e1f1f3d49ca846cb03dd926bd52b16c0`.
The build binds 322 source inputs and 77 linked native objects.

The default image's writable GDT storage starts at `0x400000`, system context
at `0x401000`, PML4 at `0x41b000`, boot stack at `0x429000`, syscall stack at
`0x43d000`, IRQ stack at `0x47d000`, and user context at `0x4bd000`. The guest
campaigns observe execution using those actual linked roots. This does not
assert an NX policy for the writable identity mapping merely from ELF segment
flags.

| Final campaign | Boots | Completed syscall returns |
| --- | ---: | ---: |
| Default writable-media boot matrix | 12 | 308 |
| Default read-only-media boot matrix | 12 | 308 |
| PMM at multiple RAM sizes, including low-memory refusals | 10 | 616 |
| Anonymous allocation and release | 4 | 132 |
| Anonymous protection changes | 4 | 140 |
| Owned usercopy | 4 | 116 |
| Owned positional iovec | 8 | 224 |
| **Production image total** | **54** | **1,844** |

A separate four-boot PC/Q35 entry fixture executes 49 GS/setup inputs against
each of the legacy and arena profiles, for 196 actual native calls. It reuses
the arena terminal objects from the production build and keeps this fixture
claim separate from default-image execution. Across both kinds of campaign
there are 58 completed guest boots.

Native host campaigns also compare complete roots for boot-memory admission,
descriptor construction, paging, user context, PMM coordination, user-page
claims, and the retained standalone anonymous coordinator. Privileged
terminals execute in guests; the host coordinator's terminal substitutions
retain their explicitly bounded model scope. The cache campaign performs a
real wrapper reuse, verifies that no revision, symlink, report, or executable
bytes change, and rejects four modified mandatory stack-proof reports after
a same-process positive readback.

Complete object comparison against parent
`128a9cc43aa57d6522d5bf11edc3766a266128a4` retains 61 objects and 1,831,696
bytes exactly. The 16 changed objects keep their original lengths and public
export map. The positional-iovec caller is byte-identical. Eighteen logical
source derivations map to 16 linked changes because two snapshot sources
compose one object and the separately retained anonymous coordinator is not
linked into the runtime.

Development failures and superseded observations are retained as historical
evidence and are not counted in the final matrix. Local source, compiler,
object, cache, and PC/Q35 receipts support this qualification. A queued remote
CI job supplies no additional passing evidence.

## Remaining limits

This remains one fixed BSP process, a bounded physical layout, a fixed DMA
queue, and the existing resident file and user-memory policies. It does not
qualify SMP, arbitrary kernel relocation, general DMA isolation, hardware
hotplug, dynamic kernel allocation, full Linux syscall or driver coverage,
or a universal mixed-profile compiler gate. Assembly still supplies the
remaining architecture entry and orchestration work recorded by the runtime
report. Future growth must remain below the new ceiling or adopt another
coherently qualified resource and mapping design.
