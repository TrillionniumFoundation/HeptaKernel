# Native supervisor user-copy transport

`src/x86_native_usercopy.hepta` implements a separately qualified, bounded
transport between a user window and a resident kernel buffer. Native HIA emits
the byte-copy loop and its supervisor page-fault entry in the same ELF object.
The qualification fixture installs that entry directly into IDT vector 14;
it has no assembly copy, page-fault recovery or IRET implementation.

The release-2 production campaign passes 74 PC/Q35 executions, including 30
actual recovered supervisor faults and four subsequent resident-copy checks.
This is a transport component. The standalone campaign does not execute a
Linux syscall or establish general process memory ownership. Full Linux
acceptance remains **HOLD**.

## Raw machine interface

The terminal operation `x86.usercopy.checked()` uses the isolated
`hepta.hia.program.usercopy.v1` profile. Its raw register contract is separate
from an ordinary typed HIA function argument list.

| Register | Meaning |
| --- | --- |
| RDI | User address |
| RSI | Resident kernel buffer address |
| RDX | Requested byte count, at most 4,096 |
| RCX | 0: copy from user; 1: copy to user; 2: query native page-fault entry |
| RAX | Completed prefix, full-width `-EINVAL` / `-EFAULT`, or queried entry |

Both directions use `[0x600000, 0x602000)`. A nonzero numerical request must
remain wholly in that interval. The kernel buffer must be nonzero,
lower-canonical and numerically disjoint from the entire window. This explicit
window matters because the qualification image also has low supervisor
mappings; canonical-address admission alone would not establish user ownership.

Invalid direction/count/kernel geometry returns `-EINVAL`; an out-of-window
user range returns `-EFAULT`. Query returns the handler address before
data-operand admission. A valid zero-count copy returns zero without touching
either data operand. Neither operation claims an absence of stack access.

The prefix advances only after both byte operations complete. An admitted user
fault returns the completed prefix; a first-byte fault therefore returns zero.
The VFS caller distinguishes that from an admitted zero-length operation.
The transport itself changes neither file cursors nor inodes.

The copy function follows ordinary SysV caller-clobber rules. Its page-fault
handler restores all 15 interrupted general registers and the hardware frame,
changing only saved RIP to the native prefix-return path. That path sets RAX
to the completed prefix. GS bases are not exchanged. Explicit byte operations
permit DF to remain set.

## Qualified machine and ownership contract

Nonzero copying checks CPL0, IF clear, CR0.WP set, four-level paging, and SMAP
disabled. The caller supplies:

- Single-BSP synchronous execution without nested entry or NMI work.
- Resident code, kernel buffer and stack storage, without a live kernel red zone.
- Ownership of the two-page user window and its mapping changes.
- Physical disjointness of resident and user buffers; numerical disjointness
  cannot exclude physical aliases.
- The same virtual code alias for calling the copy entry and installing the
  query-returned handler.

The handler accepts only its own user-load/store instruction, matching
direction and access type, CR2 equal to the current user byte, and an
in-progress prefix below the admitted count. Other faults terminate at a
native diagnostic guard; they do not become short successful copies.

These are not general Linux access, page-table ownership, SMAP, concurrent
unmapping, preemption, signal or SMP guarantees. The old CPL3 page-fault
profile remains unchanged; its entry and GS requirements differ.

## Compiler identity and qualification

`compatibility/hia-usercopy-toolchain-lock.json` records the separate profile.
The original ordinary, kernel, CPL3 page-fault and syscall locks remain exact.
The overlay authors Core HIA compiler source, and native HIA emits the
implementation bytes. GNU assembler supplies only an independent reference.

Qualification includes three matching native generations, two identical
standalone rebuilds with empty PATH, 45 malformed-program refusals and eight
unchanged existing kernel-profile ELF outputs. Validation requires the exact
ten-file input set, the qualifier itself, the canonical terminal source and
the generated compiler identities.

| Artifact | SHA-256 |
| --- | --- |
| Standalone compiler | `1dc206261194bc1b17a671ce85f0948301af0e53dc7d59ce4159f858379a7cfa` |
| Native B1/B2/B3 | `30594bd9b2903c2d736324830272309f33e28d92fa73442a975ec30e4fc71b9a` |
| Native terminal text | `f783e9f97b252285d3e7b17fa3b5eb41901937673dc139f6880827d8e4ab5d67` |
| Canonical terminal source | `cdd66c9d6481829bb835ec58cfaea5f88c167288af59ef3574020c4ee2a33828` |

## Build and repeat

Use a clean Hepta checkout at kernel pin
`565ee9bb13c06e6aaf748611747617379b76c4c2`, including its qualification fixtures.
Each bootstrap/campaign uses a fresh output directory to preserve prior runs.

```sh
python3 -B tools/bootstrap_hia_kernel.py \
  --root /absolute/path/to/pinned-hepta --output build/base-kernel-compiler
make bootstrap-hia-usercopy \
  HEPTA_USERCOPY_UPSTREAM_ROOT=/absolute/path/to/pinned-hepta \
  HEPTA_KERNEL_COMPILER_DIR=build/base-kernel-compiler \
  HEPTA_USERCOPY_COMPILER_DIR=build/usercopy-compiler
make test-native-usercopy \
  HEPTA_USERCOPY_COMPILER_DIR=build/usercopy-compiler \
  QEMU=/usr/bin/qemu-system-x86_64 QEMU_BINARY=/usr/bin/qemu-system-x86_64 \
  NATIVE_USERCOPY_OUTPUT=build/usercopy-guest
```

For a local launcher, `QEMU` identifies the launcher and `QEMU_BINARY` the real
emulator executable. The recorded campaign uses QEMU 10.0.13, binary SHA-256
`d3c1a558ad220e77a4412048c8d96b44f8c2b41c7ad2a4ecfe522a4b122fe067`.
Firmware and package versions are recorded separately.

## Observed transport coverage

The 37 cases run on PC and Q35. They cover both directions, zero/full-page
counts, first-byte and several partial prefixes, writable/read-only second
pages, numerical admission, complete physical user/kernel buffers and
canaries, GS bases, registers, stack, DF with an unaligned stack and a later
ordinary copy after recovery. Recovered-fault checks compare all interrupted
registers except the intended RAX result and all flags except RF's architectural
observation difference.

Faults bind to the actual emitted instruction, CR2 and access error. Supervisor
nonpresent reads, nonpresent writes and protected writes produce errors 0, 2
and 3. Unrelated and resident-counterpart faults reach their exact guards.
Native text is bound in both the linked ELF64 and QEMU-loadable ELF32 images.

An additional eight-run campaign checks two production baselines and three
source-compiled result/register controls on both machines. The production
observer detects each specific mismatch while all other output bytes and the
original hardware fault frames remain equal. These controls leave admission
conditions unchanged. Repeat it with `make test-native-usercopy-controls`, the
same compiler/emulator options, and `HEPTA_USERCOPY_UPSTREAM_ROOT` identifying
the clean pinned Hepta checkout.

The retained [publication evidence](../validation/native-usercopy-20261210/README.md)
contains the source inputs, compiler generations, images, observations and
independently reread manifests for both campaigns.

Bootstrap and observation remain explicitly non-HIA fixture code. The ordinary
borrowed-view linker does not certify this privileged object; it has separate
compiler and execution qualification. Existing read-stage/write-commit
modules consume a prefix at request offset 128. The subsequently qualified
[resident VFS composition](native-usercopy-vfs.md) obtains that prefix from
actual copying after admission, preserving the request and publishing through
the existing native providers. Its call coordinator remains assembly. General
ownership and complete read/write syscall obligations remain open.
