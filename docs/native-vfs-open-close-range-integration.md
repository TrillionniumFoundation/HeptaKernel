# Native open and close_range in the common VFS entry

The common HIA dispatcher routes Linux x86-64 syscall 2 (`open`) and 436
(`close_range`) alongside its existing file operations. Its three disjoint
roots remain request224, private arena4192 and state9024. The common entry
interprets the signed low 32 bits of the syscall number and returns a complete
64-bit Linux result.

Legacy open borrows the checked 4096-byte user subview and calls
`native_vfs_legacy_open`. That adapter transports pathname, flags and mode to
the unchanged native openat owner with `AT_FDCWD`, then restores every request
word. The ignored R10 word remains unchanged. This qualifies bounded existing
names; general creation, pathname resolution and arbitrary user faults remain
outside the contract.

Close-range borrows saved128, private reply96 and state8992. The executable-pin
tail is outside the provider's view. Bounds and flags use Linux's low-u32
conversion. Flags 0 and 4 implement inclusive close and CLOEXEC. UNSHARE flags
2 and 6 return `-EOPNOTSUPP` until process-table sharing is owned. Unknown flags
and reversed ranges return `-EINVAL` first. Before any close, the provider
checks cumulative generation headroom for every affected shared open-file
description; a refusal cannot leave a partially closed graph.

## Native composition

The common bundle has 14 HIA objects, 28 ABI records and 14 relocations.
Packet construction and private staging add two guest objects. Appending a
compiled control needs a seventeenth object, beyond the original admission
gate's capacity. This path therefore uses the separately locked
[24-object gate](native-hia-view-prelink24.md). Its expanded object descriptors,
ABI records and dependency matrix have disjoint storage. The original gate and
compiler locks remain independently qualified.

Native admission and linking consume identical sealed bytes. The observers
check the complete relocated and loaded instruction bytes. Providers,
adapters, gate source and gate lock are explicit snapshot inputs.

## Retained qualification

The fresh integration evidence is in
[`validation/native-vfs-open-close-range-integration-20261209`](../validation/native-vfs-open-close-range-integration-20261209/).

| Campaign | Observed result |
| --- | --- |
| Combined native host | 4,336 directed calls, including 4,081 independent model comparisons; 282 persistent-state calls |
| Protected memory | 66 exact start/end calls, 12 inaccessible-shape calls and 3 unsupported calls with inaccessible arena/state |
| Real Linux mixed history | 282 calls and 4,512 observer syscalls; complete user pages, inode contents, cursors and flags compared |
| Compiled controls | 33 normally returning incorrect HIA variants detected; 5 invalid-loan variants rejected in two native compilations each |
| Range-close guest | Four PC/Q35 executions after actual file exec: two positives and two precise wrong-result detections |
| Positive range-close observations | 146 raw captures, 132 unified routes and 12 actual range calls |

The Linux subject keeps FD limit 8. `UINT_MAX` remains the actual argument.
Parent-owned inode witnesses and anonymous shared-memory synchronization let
the child close every descriptor without reopening an observer descriptor in
the subject. The report identifies the actual Linux 6.18.64 host separately
from inspection of the repository's pinned Linux source.

The guest covers holes, argument errors, CLOEXEC on descriptors 2/4/6, an
inclusive single close that preserves another reference to the same OFD, and
final `0..UINT_MAX` reclamation. Independent complete-state records are
generated before execution. A compiled wrong-result router changes only the
private reply at the first range call; it returns to CPL3 and reaches the exact
user failure instruction. Arbitrary crashes do not count as detection. The
same positive static ELF also executes on Linux.

The final legacy-open guest and existing unified-router/description-query
campaigns retain separate reports. The legacy guest tests invalid pathname,
executable-write refusal and successful append open while preserving ignored
registers. The old guest controls continue to test full-width returns, complete
staging, private-reply isolation and open-description identity.

An execution-environment reset destroyed the earlier unpushed raw outputs.
The committed source recovery and fresh execution reports replace them; lost
outputs receive no qualification credit. One fresh range-close invocation
used a relative QEMU launcher path that was invalid inside its isolated
workspace. Its failure report is retained as a tool-invocation diagnostic;
the subsequent absolute-path campaign supplies the four passing executions.

## Source binding and reproduction

The [file-exec paging guard](native-file-exec-paging-mode.md) changes the
enclosing execution source hash. All eight functions transitively reused by
the sequential I/O owner remain byte-identical. Updating the explicit source
binding reproduces the unchanged sequential, positional, open and truncate
provider sources. This comparison is retained with the integration evidence.

With the pinned compiler and absolute emulator paths in `docs/build.md`:

```sh
make test-vfs-close-range test-vfs-legacy-open test-linux-vfs-dispatch
make test-native-hia-view-prelink24
make test-guest-native-vfs-close-range test-guest-native-vfs-legacy-open
make test-guest-native-vfs-unified-router test-guest-native-vfs-dupfd-query
make test-guest-file-exec-paging-mode
```

The model still has eight FDs, eight OFDs, two resident files and one admitted
user page. Shared process FD tables, arbitrary faultable copying, general
namespaces, unbounded descriptors and complete Linux semantics remain open.
Assembly bootstrap, transport and independent observation are still present.
Full acceptance remains `HOLD`.
