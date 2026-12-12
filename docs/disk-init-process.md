# Bounded init identity and exit

The default disk-init runtime routes process identity and termination through
the native HIA frame bridge. A disk-loaded program can interleave these
requests with VFS calls. The process policy remains inside the existing
frame-bridge object; the ordinary graph still contains 32 objects.

This is one initial process on one processor. It does not add process
creation, threads, namespaces, signals, wait/reaping, resource recycling or
Linux's special PID 1 panic/shutdown policy. Full Linux acceptance is **HOLD**.

## Identity contract

The only process has PID/TID 1, no parent and initial root credentials. No
supported operation changes these identities or credentials.

| x86-64 syscall | Number | Result |
| --- | ---: | ---: |
| getpid | 39 | 1 |
| gettid | 186 | 1 |
| getppid | 110 | 0 |
| getuid | 102 | 0 |
| getgid | 104 | 0 |
| geteuid | 107 | 0 |
| getegid | 108 | 0 |

The wrapper interprets the low 32 bits of the syscall number. Its saved
snapshot retains the full incoming RAX. Identity calls validate the active
process record and complete captured frame, then use the original result
publisher. They do not stage user bytes, inspect the VFS graph or change
shared file offsets. The other captured integer registers are preserved.

Unknown requests retain the original resident VFS path. The default runtime's
unsupported-number stimulus uses 9999 because 39 is now getpid. Independently
retained VFS-only fixtures keep their original contracts.

## Process record and validation

The three disjoint resident roots are 160, 4096 and 13712 bytes. Original VFS,
snapshot and adapter offsets are unchanged. The final 32-byte process record
begins at context offset 13680.

| Record offset | Width | Meaning |
| --- | ---: | --- |
| 0 | 8 | State: 0 active, 1 exited, 2 cleanup failed |
| 8 | 8 | Exit status masked to its low eight bits |
| 16 | 8 | Canonical terminating syscall number, 60 or 231 |
| 24 | 8 | Full-width canonical descriptor-cleanup result |

The active representation is exactly four zero words. Any other record
returns internal status 17 without changing the frame, user page or context.
Shape validation precedes payload access. The original adapter still checks
CS/SS, numerical RIP/RSP bounds, required/allowed flags and RCX/R11 bindings
before process dispatch. Refused exit frames cannot close files or publish a
terminal state.

## Exit and retained ownership

exit (60) and exit_group (231) both terminate this single task. HIA snapshots
the request and constructs a private close_range(0, UINT32_MAX, 0) packet.
The existing native dispatcher validates the complete canonical graph and
generation headroom, closes all descriptors and releases their shared or
independent open descriptions.

HIA then writes the low-eight-bit exit status, terminating number and cleanup
result, publishing terminal state last. Success returns internal status 16.
The callback copies the status/number into diagnostic words 27/28, records
phase 16 and enters process_halt with interrupts disabled. It never increments
the completed-return counter or invokes the native CPL3 return path. The last
user frame keeps its incoming exit syscall instead of a manufactured result.

Cleanup failure records state 2 and returns internal status 18 to the
diagnosed kernel-stop path. It cannot resume userspace or present an internal
failure as successful exit. Canonical cleanup refusals preserve FD/OFD state.

The stored exit value is not the shifted wait status; no parent waits for or
reaps this task. Code, stack, page tables, inode data, execution pin, disk
snapshot, driver context and DMA reservations stay owned by the stopped
runtime. General reclamation and device reset remain outside this contract.

## Verification

The existing host target exercises the actual runtime object:

~~~sh
make test-native-vfs-frame-bridge
~~~

It compares complete roots for identity/VFS interleavings, both exit numbers,
status truncation, empty/shared/independent FD layouts, cleanup failures,
retained inode/pin bytes, invalid frames and re-entry after termination.

The new external guest campaign runs the frozen image on PC and Q35:

~~~sh
make test-disk-init-process
~~~

Six independently generated ext2 programs each perform twenty-four returning
calls followed by one terminal request. They cover statuses 0, 257 and -1,
both exit numbers, high syscall bits, shared cursors and separate files.
Nine calls per program exercise native `fstat`: live and duplicate FDs,
metadata before and after cursor changes, exact end-of-window output,
out-of-range output, absent descriptors and FD-before-pointer error order.
The disk program retains all 144 bytes of every successful stat in its own
data pages. The observer compares these complete records, including padding
and timestamps, and the complete unchanged FD/OFD/inode state. The implementation
and explicit resident metadata policy are described in [native fstat](native-vfs-fstat.md).
The observer checks every returned integer/segment register record, the last
raw frame, complete process/VFS context, code/data/stack, page tables, runtime
readonly bytes, disk snapshot, driver and DMA state.

A successful campaign requires six CPL0 halted endpoints, 150 actual syscall
captures and 144 completed user returns, including 54 fstat calls and 4,320
returned stat bytes. Expected results and QMP termination
stay outside the runtime image. Kernel failure, timeout or missing observation
cannot pass. Reports explicitly decline full Linux exit/reaping qualification.
