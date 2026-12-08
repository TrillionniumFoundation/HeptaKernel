# Native sequential I/O v2: numeric ranges and cursor precedence

The 9024-byte `read`/`write` owner now corrects the two errors reproduced in
the [historical sequential-I/O audit](native-vfs-io-error-order-audit.md).
Every one of its 76 real-Linux comparisons now agrees, including all 24
previous disagreements. Thirty separate PC/Q35 guest runs qualify the new
entry after actual file-backed exec. The original sequential guest and the
positional owner have also been requalified against the changed source.

This remains a bounded, exclusive-owner file profile. The complete Linux
acceptance result remains **HOLD**. In particular, the checks do not implement
arbitrary faultable user copying, concurrent descriptor ownership, signals,
unbounded files, or general Linux syscall compatibility.

## Native implementation change

`src/x86_vfs_exec_io_syscalls.hepta` retains its three-view ABI: a 128-byte
captured request, an already mapped 4096-byte user window, and the complete
9024-byte canonical descriptor/OFD/inode/executable-pin state. The entry now
performs these stages in order:

1. Check exact view sizes and the complete syscall number.
2. Route the low 32 bits of the FD and check the addressed descriptor's mode.
3. Check the numerical user address and dynamic count against
   `T = 2^47 - 4096`: `address <= T && count <= T - address`.
4. Apply the existing bounded-profile `count <= 4096` requirement.
5. Validate the complete canonical graph, executable-pin identity and absence
   of a writable OFD targeting the active executable.
6. Read the now-validated shared cursor and reject `cursor + requested_count`
   above `2^63 - 1`.
7. Admit the fixed mapped user window, then execute the unchanged transfer and
   publication closure.

The new `eio_user_range` helper has no effects. `eio_cursor_headroom` only reads
validated state; it cannot publish a cursor, inode, descriptor, or user byte.
The original graph, pin, transfer and publication functions remain textually
bound to their existing sources. No C implementation or host interpreter
executes the owner in the guest.

Separating numerical admission from mapped-window admission is necessary to
represent Linux's ordering. A positive count at `NULL` with an overflowing
shared cursor now returns `EINVAL`; an address numerically outside the fixed
user range still returns `EFAULT` first. A zero count at `T` is admitted, while
`T + 1` is refused. O_APPEND does not bypass the preflight of the original
shared cursor and requested count.

The 4096-byte count cap is a bounded-profile policy, not a claim to reproduce
Linux's general `MAX_RW_COUNT` behavior. The numerical bound is the explicit
four-level address profile derived in the historical audit; it does not follow
the execution host's possible LA57 capabilities.

## Malformed internal state

For a numerically valid but unmapped address, a malformed graph or execution
pin now produces `EIO` before mapped-window `EFAULT`. This is the deliberate
v2 internal contract. It prevents the new cursor helper from following an
unvalidated FD-to-OFD identity. A numerically invalid address is refused before
the complete graph or pin is read. Addressed descriptor and mode failures
retain their earlier priority.

An active writable OFD targeting the pinned executable remains an inconsistent
internal state and produces `EIO`, including for an empty transfer. These
malformed-owner tests have no Linux syscall counterpart and are not counted
as Linux comparisons. All tested refusals preserve the complete state, user
window, and executable pin.

## Executed qualification

| Campaign | Observed result |
| --- | --- |
| Native sequential host campaign | 4735 complete state/user comparisons against original native owners and independent scalar predicates |
| Protected-memory campaign | 36 calls covering exact starts/ends, inaccessible buffers, read-only state and pin pages, crossed graph/cursor/address failures |
| Compiled sequential controls | 20 different incorrect HIA programs detected through normal native returns |
| Prior real-Linux sequential workload | 432 matching raw read/write comparisons, shared offsets and complete file/user bytes checked |
| Real-Linux ordering regression | All 76 historical cases plus 32 inclusive-end boundary cases match; zero disagreements in 108 calls |
| New sequential v2 PC/Q35 campaign | 30 guest runs; four normal runs execute 332 raw captures and 88 native I/O calls, comprising 60 reads and 28 writes |
| Existing sequential PC/Q35 campaign | 12 runs pass again with the new object; two normal runs execute 142 captures and 26 native I/O calls |
| Regenerated positional host campaign | 6447 complete-state comparisons, 3752 additional independent-model comparisons, 18 protected-memory calls, 13 detected compiled controls and 2160 real-Linux positional comparisons |
| Regenerated positional PC/Q35 campaign | 18 guest runs; two normal runs execute 142 raw captures and 36 positional I/O calls |

The new guest program preserves every original nonterminal call and adds
descriptor/mode priority, the reserved top page, the inclusive numerical end,
and low unmapped addresses crossed with maximum shared cursors. A second normal
program orders the cursor cases before the numerical cases, so the two
compiled gate-bypass controls each reach their own observable first failure.
Both normal ELF programs also execute successfully through actual host Linux
file exec.

Each native guest I/O observation includes all 128 saved request bytes, all
4096 user bytes, and all 9024 state bytes before and after. It is joined to the
actual CPL3 capture and native return. Exact pin and writer corruptions,
corruption of another descriptor's object identity, and the corrupted user
stack canary produce distinct checked refusals. The compiled controls must
reach an exact user mismatch/fault site; a crash, timeout or arbitrary guest
failure does not satisfy their oracle.

`src/x86_vfs_exec_pio_syscalls.hepta` embeds the sequential owner. Its inherited
closure was therefore regenerated and both its existing host and guest
campaigns rerun. Its positional entry retains its established ordering and
preserves FD/OFD cursors and executable-pin bytes. An earlier openat/positional
composition receipt is not automatically evidence for these changed object
bytes; that composition requires its own repetition.

## Evidence and reproduction

`validation/native-vfs-exec-io-order-v2-20261208/` contains the five original
reports, the complete compressed artifact archive, its manifest, an
independent byte-identity collection receipt, and a compact summary. The
archive retains the frozen input sources, exact before/after fixture
derivations, compiled HIA controls, shared objects, complete guest images,
raw saved-frame and state streams, emulator traces and Linux receipts. Each
linked native object's complete text was read back from both the ELF64 image
and its Multiboot container during collection. Collection executes no new
guest or native campaign.

The historical failing audit and its archived old source/object remain
unchanged. Its original diagnostic intentionally requires the old native-text
identity; reproduce it from that snapshot. The new host campaign reuses only
its 76 input cases and independently reruns the actual Linux syscalls against
the new object.

```sh
make test-vfs-exec-io-syscalls \
  test-guest-native-vfs-exec-io-syscalls \
  test-guest-native-vfs-exec-io-v2-syscalls \
  test-vfs-exec-pio-syscalls \
  test-guest-native-vfs-exec-pio-syscalls \
  HEPTA_COMPILER=/absolute/path/to/core/native-compiler \
  HEPTA_KERNEL_COMPILER_DIR=/absolute/path/to/kernel-compiler \
  HEPTA_SYSCALL_CAPTURE_COMPILER_DIR=/absolute/path/to/syscall-compiler \
  QEMU=/absolute/path/to/qemu-system-x86_64
```

For a launcher script, also set `QEMU_BINARY` to the actual emulator ELF.
Use new output directories for subsequent runs. The existing execution-pin
workflow now includes the new v2 guest target and retains its artifacts. A
workflow change is not a receipt of remote CI execution.
