# Native HIA frame bridge in the default disk-init runtime

The default disk-init callback now makes one call to
`native_vfs_frame_bridge`. HIA validates and snapshots the captured frame,
routes bounded process identity and termination, executes the resident VFS
bridge for other requests, and publishes each returning syscall result. The callback no longer sequences separate snapshot,
VFS and result-adapter calls in assembly.

The new complete source is `src/x86_vfs_frame_bridge.hepta`. It preserves the
original resident-bridge source and the original frame-adapter bodies. The
only changes to those components are the additional export declaration and
a private name for the old adapter entry. The builder reconstructs and checks
that exact prefix before compiling. Original sources, ABI contracts and
previous qualification capsules remain independently usable.

## Interface and operation

```text
native_vfs_frame_bridge(raw:mutbuf, user:mutbuf, context:mutbuf) -> u32
effects(read,write,trap)
```

| Root or subregion | Bytes | Role |
|---|---:|---|
| Raw capture | 160 | Actual mutable hardware frame; only result RAX changes after admission |
| Resident user page | 4,096 | Existing stable VFS copy window |
| Whole context | 13,712 | Caller-owned private state and scratch |
| Context `[0,13536)` | 13,536 | Original namespace, packet, arena and canonical VFS state |
| Context `[13536,13664)` | 128 | Saved register snapshot |
| Context `[13664,13680)` | 16 | Private adapter operation/result packet |
| Context `[13680,13712)` | 32 | Active or terminal process record |

The three roots must be live, resident, physically disjoint and exclusively
owned for the complete synchronous call. The existing single-BSP, fixed user
window and interrupt-state contract still applies. The wrapper checks exact
root lengths before payload access. A shape mismatch returns status 1 and
preserves every root.

For correctly shaped roots, HIA first requires the active all-zero process
record. A terminal or malformed record returns status 17 without mutation.
HIA then resets the private adapter packet, invokes
the original snapshot operation, and ends both context loans. Invalid frame
selectors, geometry, flags or RCX/R11 bindings return the original status
3, 4, 5 or 6 before user or VFS access. That refusal may have reset the private
16-byte adapter packet; it does not claim the whole context is unchanged.

After a valid snapshot, identity queries publish the fixed init PID/TID,
parent and credentials without touching the user page or VFS state. Exit and
exit_group close canonical descriptors and publish a terminal process record;
internal status 16 enters the callback's permanent kernel halt. Cleanup failure
uses diagnosed status 18 and cannot return to userspace. The
[process contract](disk-init-process.md) defines status storage and retained
resources; full Linux process semantics remain open.

For other requests, constant disjoint sibling loans expose saved128 and
the unchanged original context to the resident bridge. The existing common
router retains signed-low32 Linux syscall interpretation. The saved snapshot
retains the original full-width incoming RAX. The bridge result remains u64,
including large seek offsets and negative errno encodings.

HIA then constructs the original result-adapter packet and calls the original
result operation locally. Successful frame processing returns status zero;
the syscall's complete result is in raw frame offset 112. A syscall error is
therefore distinct from an invalid internal frame. The assembly callback
observes the result and returns the selected frame pointer to the qualified
native privilege-return path.

## Native build and integration

The unchanged disjoint compiler emits the new module twice with empty PATH
and identical output. Its ordinary object replaces the previous bridge
object at exactly one position in the existing 32-object graph. The native
gate admits 32 objects with 68 ABI records and 41 rel32 imports. The additional
import call is the native dispatcher used for terminal descriptor cleanup;
frame-adapter calls remain local HIA calls.

The former separate adapter object is omitted from the actual runtime link.
The final graph contains 32 ordinary disk/VFS/ELF objects, five independently
admitted memory/layout owners and five separately qualified privileged/device
objects: 42 objects in total. Every native text byte, declared relocation,
allocated load section and ELF64/ELF32 conversion remains checked. Thirteen
assembly call sites remain; one enters the native frame bridge. No general
42-object or mixed-privilege gate is claimed.

The new context remains inside the admitted linked-image reservation. Its
saved-register tail is 16-byte aligned. The initial development build refused
an unaligned placement before execution; the final placement has an explicit
alignment directive and both native context extents are checked by the linker
observer.

## Verification

`make test-native-vfs-frame-bridge` executes the actual runtime's ordinary
graph on the host. An independent named-register and VFS model compares the
complete raw frame, user page and context after every call, with surrounding
canaries. The suite includes populated and empty-file traces, descriptor
reuse, aliases, positional reads, low32 normalization, large seeks and full
negative results. Typed frame refusals and ordinary shape refusals establish
the wrapper's admission behavior separately.

`make test-disk-init-runtime` runs the independently generated disk programs
through the same persistent callback in PC and Q35 guests. Its runtime has no
embedded expected results or call quota. The observer checks complete final
context and raw frames, user register returns, physical mappings and retained
device resources. It counts actual frame-bridge invocations; internal calls
to the old bridge and adapter are not independently observed runtime counts.

The [retained original frame-only evidence](../validation/native-vfs-frame-bridge-20261211/)
predates the process-record extension. It records 50 ordinary host calls,
six shape refusals and ten typed frame refusals,
with 1,183,776 complete root bytes compared. The writable-media campaign passes
all ten PC/Q35 boots, including four independently generated positive programs
and six diagnosed refusals. The positives complete 308 actual syscalls,
308 native frame-bridge calls and 308 full CPL3 returns. A separate complete
readonly-media campaign uses the exact same 1,275,812-byte kernel image.

The expanded host suite and `make test-disk-init-process` separately qualify
identity/VFS interleaving and terminal cleanup in the current context. Their
reports must not be substituted with the retained older frame-only evidence.

This change removes assembly ownership of the bounded frame/VFS sequencing.
Assembly still performs the initial handoff, mode switch, descriptor setup,
page-placement marshalling and ABI pointer/length marshalling. Fixed ELF layout
admission and stack-request construction now have a separate native HIA owner. The resident bridge
still copies the full mapped user page. General faultable copy, process
ownership, scheduling, SMP and complete Linux acceptance remain open.

Full Linux acceptance remains **HOLD**.
