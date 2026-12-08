# Native Linux-number entry for linked I/O

`src/x86_linux_vfs_io_dispatch.hepta` adds one native HIA entry above the
existing three-object execution-pin I/O composition. It normalizes the Linux
x86-64 syscall number and calls the unchanged strict dispatcher through a
read-only reborrow. The native compiler emits all four objects and three actual
cross-object call relocations; no host callback implements normalization or
file effects.

## Working-copy interface

The exported `native_linux_vfs_io_dispatch` has this synchronous ABI:

| Argument | Exact length | Access and contract |
| --- | ---: | --- |
| Request | 128 bytes | Exclusive mutable working copy of saved registers |
| User window | 4096 bytes | Exclusive mutable window at the owner's fixed numerical base |
| Canonical state and executable pin | 9024 bytes | Exclusive mutable state with the existing owner invariants |

All three external ranges must be accessible, stable and mutually disjoint.
The caller retains the original raw capture separately. This API deliberately
does **not** accept the immutable original capture as its mutable request.

Before reading or writing any buffer, HIA checks all three lengths. A malformed
shape returns `-EIO` and changes no bytes. An admitted request replaces bytes
4–7 with the sign extension of bit 31 in its syscall-number word. Bytes 0–3
and 8–127 remain identical. The caller therefore receives a normalized working
request even when the normalized syscall is unsupported or a provider refuses
the operation. User and state effects retain the original provider contracts.

The entry then takes a read-only loan of the normalized request, calls
`native_vfs_linked_io_dispatch`, ends the loan and returns the exact original
u32 result bit pattern. The strict router and both original Core provider
bodies are unchanged. Only `read`, `write`, `pread64` and `pwrite64` are routed;
all other normalized numbers return `-ENOSYS` in this bounded subset.

Linux's signed-low32 rule is established by the pinned
[entry_SYSCALL_64 source](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/arch/x86/entry/entry_64.S)
and [syscall_get_nr](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/arch/x86/include/asm/syscall.h).
This is a new composition entry, not a change to the earlier owners' documented
strict full-width-number interface.

## Build and qualification

With the already qualified locked Core and borrowed-view compilers:

```sh
make test-linux-vfs-io \
  HEPTA_COMPILER=/path/to/core/native-compiler \
  HEPTA_LINK_VIEWS_COMPILER_DIR=/path/to/link-views-compiler
```

`build-linux-vfs-io` builds just the four-object bundle. Both targets require
fresh output directories. Each object is compiled twice with an empty `PATH`.
The native HIA prelink gate admits four objects, seven ABI records and three
call relocations; the linked observer checks all text and permits changes only
in the declared relative call operands. Its report includes unchanged original
provider body identities and the exact new entry object.

The subsequent sealed-input composition also passes the four recorded compiler
output hashes into the shared admission/link function. It checks that every
native gate, metadata observer and linker input comes from the same sealed
Linux memfd snapshot, and that all four admitted hashes equal the linked-object
bindings. The build freezes and rereads the snapshot helper and other imported
local build/observer sources. The HIA entry bytes and original provider bodies
are unchanged by this build-integrity update.

The completed local host campaign observes:

| Observation | Count |
| --- | ---: |
| Full request, user and canonical-state comparisons | 3221 |
| Additional persistent-state calls checked against a Python inode/OFD model | 137 |
| Protected-memory calls, including inaccessible and read-only shape refusals | 60 |
| Actual Linux raw syscall comparisons | 72 |
| Normally returning compiled incorrect entries detected | 7 |
| Guest executions in this host campaign | 0 |

The Linux comparisons contain 36 invalid-descriptor/unsupported-number calls
and 36 successful-or-EOF calls on an owned temporary file and its duplicated
descriptor. Both paths preserve the requested high32 variations. For positive
calls, the test compares complete user bytes, all file bytes and the shared
descriptor cursor after every actual syscall, in addition to complete native
state and an independent object model. The allowlist is restricted to the four
I/O numbers, 4095 and -1; no arbitrary syscall number is executed on the host.

The seven controls independently omit normalization, zero-extend a negative
low32 value, select bit 63, skip byte 4, overwrite byte 8, suppress the provider
result, or normalize before an invalid user-length refusal. Each returns
normally and is detected by the expected request, return or state bytes. A
crash or timeout is never accepted as a detected control.

The source/test report retains full input identities, actual objects, linked
text, guard and Linux stdout, complete interleaving hashes and control results.
These are local execution results with restored, hash-verified locked compiler
artifacts; they are not a claim of a fresh compiler bootstrap or remote CI
success. The dedicated workflow reproduces the compilers from their pinned
sources before running the target.

## Remaining scope

The initial host publication did not qualify its new entry after actual guest
exec. A subsequent [native Linux-number guest campaign](native-linux-vfs-io-guest.md)
now uses a native HIA request copier and separate working view on PC and Q35.
Its normal pair observes 142 raw captures and 38 native I/O calls, including
32 actual post-exec high-RAX requests. Complete original raw frames, saved
register blocks, working-copy normalization, immediate request guards and
file effects are checked. Four additional guest runs detect two separately
compiled incorrect HIA implementations. The earlier strict entry and owner
profiles retain their own original contracts and evidence.

General faultable copying, process-owned memory and VFS state, concurrent
ownership, all remaining syscalls, assembly bootstrap/transport and the other
whole-kernel requirements remain open. Full Linux acceptance remains **HOLD**.
