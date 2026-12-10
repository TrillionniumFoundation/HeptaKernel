# Native regular-file FIONREAD in the common VFS route

The typed common VFS dispatcher now routes x86-64 syscall 16 to the native HIA
regular-file `FIONREAD` provider. A real CPL3 program reaches that provider after
file-backed exec, checks the four bytes written to its user page, and continues
through the existing file operations. The same ELF also executes on Linux.

This closes the integration gap for the bounded regular-file operation documented
in [the standalone provider contract](native-vfs-fionread-syscalls.md). It does not
close whole-Linux acceptance, which remains **HOLD**. This guest still has assembly
boot and observation code; `all_target_code_hia` remains false.

## Typed route and byte ownership

`src/x86_linux_vfs_dispatch.hepta` imports the compiled provider through the existing
typed view ABI. The common dispatcher first normalizes the raw syscall number to
its low 32 bits. The new route borrows these exact subviews:

| Root | Borrowed range | Preserved range |
| --- | --- | --- |
| Request, 224 bytes | Saved syscall registers, bytes 0–127, read view | Namespace bytes 128–223 |
| Arena, 4,192 / 33,264 / 33,272 / 33,288 bytes | User page, bytes 0–4,095, mutable view | Every byte from 4,096 to the end |
| Canonical owner, 9,024 bytes | File graph, bytes 0–8,991, matching the provider ABI | Exec pin, bytes 8,992–9,023 |

The provider reads the file graph without changing any owner byte. Its mutable
state capability matches the existing provider ABI; this operation has no state
publication. It writes exactly four little-endian bytes for a successful query.
The route ends all three loans and sign-extends the provider's 32-bit result to the
common dispatcher's 64-bit result. Namespace bytes, private arena storage, and the
exec pin never become provider-owned output.

The caller must supply disjoint roots and resident, writable memory for the user
view. The fixed guest copies a mapped 4,096-byte user window into its kernel arena
and copies that window back after dispatch. This is not a general faultable
`copy_to_user` implementation. The four byte stores do not establish atomicity
against hardware faults or other threads.

The provider follows the pinned Linux regular-file calculation:
`low32(inode_size - shared_file_position)`. In particular, a position past EOF can
produce a negative signed integer, and the result wraps modulo 2³². The fd and
command use their low 32 bits; the destination pointer retains all 64 bits.
Descriptor validity precedes command and destination checks. The ordinary file
query does not require a readable descriptor.

The reference is
[Linux `fs/ioctl.c` at commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/fs/ioctl.c), Git blob
`1c152c2b1b67deb7c156ce513dea072aaa0ebdea`, particularly the ordinary regular-file
`FIONREAD` branch. Other ioctl commands return the explicit profile refusal `-95`
after descriptor validation; that refusal is not a claim to reproduce Linux's
general ioctl behavior. Pipes, terminals, sockets, devices, `O_PATH`, and arbitrary
filesystem-specific operations are outside this provider's contract.

## Qualification recorded on 2026-12-10

| Qualification | Actual result |
| --- | --- |
| Standalone native provider, previously published | 2,799 model calls; 1,332 raw Linux comparisons; 72 guard calls; 10 compiled incorrect providers detected |
| Common typed route | 11,196 complete-root calls: the 2,799-input campaign across all four accepted arena sizes |
| Original common route campaign | 4,336 directed cases passed against the existing independent providers |
| Compiled adapter controls | Wrong 9,024-byte canonical subview and unsigned errno extension both detected |
| Actual CPL3 positive runs | `pc` and `q35`: 73 captures, 66 common routes, 20 scenario ioctl calls each |
| Positive guest totals | 146 captures, 132 common routes, 40 scenario ioctl calls: 36 FIONREAD commands and four invalid-fd precedence checks with an unknown command |
| Incorrect native provider guest control | Reversed subtraction detected on both machines after its first normally returning FIONREAD call |
| Raw Linux execution | Identical 3,601-byte ELF passes all return checks and all 11 successful signed-int destination checks |

Every common-route call compares the entire request, arena, and canonical owner
with an independent expected result. The saved records contain all before and
after bytes. The guest records the packet adapter, incoming user copy, native
common call, and outgoing user copy separately, with exact root lengths and
immediate guards. Both the 9,024-byte canonical owner and private 96-byte reply
remain unchanged by each FIONREAD operation.

The positive guest includes shared and independent open descriptions, a cursor
past EOF, low-32 fd and command truncation, an unaligned destination, the last valid
four-byte destination in the page, invalid descriptors, invalid full-width
pointers, and queries after existing write and append operations. Its final file
graph remains equal to the original common-router scenario's independently
computed final graph.

The reversed-subtraction control compiles an incorrect HIA provider, links it via
the same typed ABI, and normally returns zero. Its first result bytes are `07 00
00 00` instead of `f9 ff ff ff`. Both guests reach the exact CPL3 `UD2` site from the
new byte comparison. The checker separately requires the selected syscall return
RAX to be zero and the later fault-state RAX to contain the stack-guard constant
loaded by the existing user register checker. All other selected general-purpose
registers must still match. This distinguishes the wrong byte result from a
syscall-return failure or damaged graph.

The production common bundle has exactly **23 objects, 53 ABI records, and 36
relocations**, admitted by the locked 24-object native gate. Adding packet and
staging providers yields **25 objects, 56 ABI records, and 36 relocations**, admitted
by the separately locked 32-object gate. The negative provider/router pair yields
27 objects. Object counts, sealed input hashes, source locks, and relocation
bindings remain checked; the original gate capacities are unchanged.

The existing eleven guest suites were also rerun with the new provider: 68
observations, comprising 22 positive runs, 40 detected native controls and six
expected refusals. The complete prior host campaign passes 31,650 recorded calls,
52 protected-memory probes and 17 compiled controls. Vector controls still replace
exactly one adapter. The common guest transport contains 25 objects; the existing
write-user probe adds one more, and retained controls can reach 26 or 27. Every
guest composition uses the unchanged locked 32-slot admission profile.

Retained evidence separates the original development attempts, the actual main
Make invocations, and the final prior-route regressions:

- [Development qualification and earlier attempts](../validation/native-vfs-fionread-integration-20261210/README.md).
- [Current Make entry points and complete source closures](../validation/native-vfs-fionread-main-20261210/README.md).
- [All prior guest and host regressions](../validation/native-vfs-fionread-regression-20261210/README.md).

## Reproduction

Use the repository's pinned native compiler installations. The following commands
are the direct test entry points; each output directory must be new:

```sh
python3 -I -S -B tests/test_hia_linux_vfs_fionread_dispatch.py \
  --compiler .toolchain/compiler/native-compiler \
  --views .toolchain/link-views-compiler/compiler-rebuilt-2 \
  --subviews .toolchain/link-subviews-compiler/compiler-rebuilt-2 \
  --disjoint .toolchain/link-disjoint-compiler/compiler-rebuilt-2 \
  --output /tmp/fionread-common

python3 -I -S -B tests/test_guest_native_vfs_fionread.py \
  --compiler .toolchain/compiler/native-compiler \
  --kernel-compiler-dir .toolchain/kernel-compiler \
  --capture-compiler-dir .toolchain/syscall-capture-compiler \
  --link-views-compiler-dir .toolchain/link-views-compiler \
  --link-subviews-compiler-dir .toolchain/link-subviews-compiler \
  --disjoint-compiler-dir .toolchain/link-disjoint-compiler \
  --qemu .toolchain/qemu/qemu-system-x86_64-kernel-guest \
  --qemu-binary .toolchain/qemu/usr/bin/qemu-system-x86_64 \
  --output /tmp/fionread-guest
```

The Make targets are `test-hia-vfs-fionread-dispatch` and
`test-guest-native-vfs-fionread`, with corresponding output variables
`NATIVE_VFS_FIONREAD_DISPATCH_OUTPUT` and `NATIVE_VFS_FIONREAD_GUEST_OUTPUT`.

The complete source snapshots, compiled objects, raw observations, independent
model bytes, Linux receipts, controls, and earlier failed harness attempts are
stored in
[`validation/native-vfs-fionread-integration-20261210`](../validation/native-vfs-fionread-integration-20261210/README.md).
Those earlier failures are retained with their reasons; only the final passing
runs count as qualification. The pre-existing guest regression suites are tracked
separately from this new-operation campaign.
