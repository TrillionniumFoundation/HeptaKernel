# Typed ext2 directory descriptors in a six-object HIA guest

This fixture boots an isolated x86 guest with the typed directory FD owner and
five other HIA objects. The privileged HIA snapshot reads a complete read-only
ext2 image from a legacy virtio block device. Three public FD-owner entries then
operate on the same resident state through initialization, open, directory
enumeration, duplication, seeking, closing and reuse.

The fixture is a bounded guest acceptance test. It does not change the default
kernel image, syscall dispatch, pathname lookup, user copying, scheduler or Linux
compatibility gate. Syscall 217 remains incomplete at the default-runtime level.
The guest runs these explicit HIA exports from a small non-HIA observer.

## Components and admission

The six objects are compiled twice with their original qualified profiles.
The subject compilation count is twelve. The ordinary link gate is compiled once
by Core. This run performs no new toolchain bootstrap.

| Object | Compiler | Public entries and role |
| --- | --- | --- |
| Privileged snapshot | Kernel | Original f0, strictly renamed to native_ext2_snapshot; virtio PCI, queue, sector reads |
| Directory FD owner | Disjoint | native_ext2_dir_fd_init, native_ext2_dir_fd_open, native_ext2_dir_fd_dispatch |
| Batch coordinator | Disjoint | native_ext2_dir_emit_batch |
| Image mapper | Views | native_ext2_dir_linear |
| Directory snapshot | Views | native_ext2_dir_snapshot |
| Linux record emitter | Views | native_linux_dirent64_batch |

The five ordinary objects pass the original native gate as five objects, twelve
public ABI records and five import relocations. Provider topology must precede
each caller. The privileged Kernel snapshot retains its original separate
binding; it is not counted as an ordinary views ABI record.

Every original HIA text byte is compared against the final linked ELF64 text,
allowing only the declared rel32 import patches. The converted ELF32 must have
identical allocated sections and load contents. The three FD-owner call sites
and the snapshot call site must be direct calls to their exact exports. The
original snapshot uses five machine arguments, while each FD-owner entry uses
the six SysV words for three views.

## Continuous state and complete observations

The guest initializes one canonical 8,992-byte state from caller input. The
header, sidecar and mirror start at zero; other context bytes start at 0x5a.
After that initialization, the observer changes only the four public request
words before each owner entry. It never replaces the canonical state, copies a
model-generated result into guest memory, or clears the owner's scratch between
calls. The same context survives all operations in a boot.

| Resident range | Address and extent |
| --- | --- |
| Identity map | 32 MiB |
| Boot code, all HIA text and 256 KiB stack | Below 0x300000 |
| DMA area | 0x400000, original 0x9000 bytes |
| Device context | 0x500000, 256 bytes |
| Read-only image snapshot | 0x800000, up to 8 MiB |
| Owner context | 0x1100000, 1,336,192 bytes |
| Caller output | 0x1400000, 4,096 bytes |

Each actual owner return emits its complete context, complete output, four
64-byte guards, request, return code, entry identity, call/return addresses,
stack pointer and execution counters. A final record emits the complete image,
device state, all six loaded native text regions, input plan and stack guard.
The raw trace is retained without reducing it to selected fields or hashes.

The independent reference predicts the whole context, including canonical
FD/OFD rows, typed sidecars, mirror, old reply, staged output, coordinator request,
linear payload and unused scratch. It carries that context forward separately
from the guest. Every actual record is compared before any walk entry is counted.

## Workload

Each image runs once on PC and once on Q35 with a pinned QEMU runtime. Both
boards use the same transitional virtio block device and read-only backend.

The three original e2fsprogs images use 1,024-, 2,048- and 4,096-byte filesystem
blocks. Their root and lost+found payloads contain a total of 249 live records.
The additional independent raw-format image contains a complete 1 MiB directory
with 1,026 live records and permuted direct, single-indirect and double-indirect
data blocks. It is walked fully to EOF, not sampled only at its pointer boundaries.

For each boot, the plan runs initialization and root-directory open, a one-byte
capacity refusal, dup, a 24-byte partial result, SEEK_CUR(0) through one alias,
SEEK_SET(0) and cursor observation through the other, a complete directory walk,
both closes, and allocation reuse. Real images then completely walk lost+found.
The maximum image checks non-directory inode rejection before reopening and
partially enumerating the root again. All final typed bindings must be cleared.

The source model plans 18 owner calls per real-image boot and 32 per maximum-image
boot: 172 calls over eight boots. Planned counts are not execution evidence.
The run report derives actual calls from the complete validated records. Across
both boards the full walks contain 2,550 records. The image reader performs
106,500 sector completions across the eight snapshots.

## Stack qualification

The new helper consumes the saved complete Intel objdump stream from each
actual linked six-object ELF. It matches every disassembled byte to the native
text, follows all reachable direct calls and CFG paths from the three owner
exports and the snapshot, and requires exact stack states at merges. Unknown
stack changes, indirect transfers, recursion, frame violations and unbalanced
normal returns are refused.

The guest separately observes a pre-call RSP of stack_top minus 16 for every
public native entry. Including CALL's return address gives a 24-byte fixture
entry debt. The computed native chain is combined with that debt, the 64-byte
bottom guard and an explicit 4,096-byte reserve, then checked against 262,144
bytes. The previous five-object stack result is not reused as the new proof.

This proof covers the admitted native call graph and supported instruction
semantics. It does not establish arbitrary-pointer safety or asynchronous
IRQ/fault-handler stack capacity. Interrupts are disabled in this isolated
fixture; every fault follows the failure path and zero fault events are required.

## Replay and refusal controls

Saved verification checks every retained artifact, source, tool, object, ABI,
native relocation, ELF conversion, stack proof and trace again. It invokes the
original native ordinary gate once. It re-observes the original eight traces;
it launches zero new guests and makes zero new FD-owner calls.

The retained-trace controls change an owner return, owner call site, typed
binding, canonical mirror, shared OFD cursor, output guard or loaded native text,
and remove the final guard byte. Each changed trace must be rejected. These are
offline observer controls and are not counted as new guest executions.

## Commands

The standalone targets are defined in tools/ext2_dir_fd_owner_guest.mk. Compiler
and QEMU paths must point to complete qualified directories accepted by the
original loaders. Output directories must not already exist.

~~~sh
make test-x86-ext2-dir-fd-owner \
  EXT2_FD_OWNER_GUEST_CORE_COMPILER=/absolute/core/native-compiler-rebuilt-2 \
  EXT2_FD_OWNER_GUEST_VIEWS_COMPILER_DIR=/absolute/views \
  EXT2_FD_OWNER_GUEST_KERNEL_COMPILER_DIR=/absolute/kernel \
  EXT2_FD_OWNER_GUEST_DISJOINT_COMPILER_DIR=/absolute/disjoint \
  EXT2_FD_OWNER_GUEST_QEMU=/absolute/qualified-qemu/runtime/run-qemu \
  EXT2_FD_OWNER_GUEST_QEMU_BINARY=/absolute/qualified-qemu/runtime/usr/bin/qemu-system-x86_64 \
  EXT2_FD_OWNER_GUEST_OUTPUT=build/ext2-dir-fd-owner-guest

make test-x86-ext2-dir-fd-owner-verify \
  EXT2_FD_OWNER_GUEST_OUTPUT=build/ext2-dir-fd-owner-guest \
  EXT2_FD_OWNER_GUEST_SAVED_OUTPUT=build/ext2-dir-fd-owner-guest-saved
~~~

The equivalent Python entry is tests/test_x86_ext2_dir_fd_owner.py. Fresh runs
require all four compiler arguments and both QEMU arguments. Saved verification
accepts only --verify-only with the original report and --output with a fresh
directory, and uses the original bound tools. No default image or runtime graph
is rebuilt.

## Retained qualification

The 2026-12-22 final R2 run completed all eight boots and saved verification.

| Cohort and phase | HIA compilations | Native ordinary gate calls | New guest boots | New FD-owner calls | Saved calls re-observed |
| --- | ---: | ---: | ---: | ---: | ---: |
| R1 fresh, PASS | 12 subjects + 1 Core gate | 1 | 8 | 172 | 0 |
| R1 saved, FAIL | 0 | 1 | 0 | 0 | 0 |
| R2 fresh, PASS | 12 subjects + 1 Core gate | 1 | 8 | 172 | 0 |
| R2 saved, PASS | 0 | 1 | 0 | 0 | 172 |

R1's guests passed; its saved comparison refused the Python tuple representation
of stack states against JSON lists. R2 changes only the consumer's representation
normalization after recomputing the complete proof. The original complete proof
and its JSON-normalized form were independently compared, and every other
top-level AST node in the runner was identical. R1's original PASS and FAIL files
remain unchanged in the evidence.

All four final six-object executables prove 182 reachable functions and 39,169
reachable instructions. Their maximum native call chain is 18,360 bytes. With
the 24-byte fixture debt the peak is 18,384 bytes; with the guard and reserve the
required extent is 22,544 bytes, below the 262,144-byte stack. The raw decoder
streams and full per-instruction stack states are retained.

The final evidence is under
validation/native-ext2-dir-fd-owner-guest-20261222/. The raw archive contains both
cohorts, the pre-execution planning failures, qualification inputs, commands,
all guest traces and complete stack-helper refusal diagnostics. The final R2
qualification reports eight guest boots; the separate historical execution total
over R1 and R2 is sixteen. Neither total is a default Linux syscall acceptance
claim.

