# TLS callback v3: actual CPL3 capture contract

This is a qualification contract for the isolated v3 callback candidate.
Only a complete PASS report from the associated driver establishes the
executions below. The ordinary component remains a separately published
qualification. Whole-Linux acceptance remains HOLD.

The fixture enters CPL3 with the unchanged qualified HIA enter-user terminal.
Actual SYSCALL enters the unchanged qualified HIA capture through its bound
LSTAR. The original callback-observe object records the actual frame pointer
and actual callback RSP before the new HIA route and finish exports run.
The original callback dispatch and finish providers remain byte-identical.

The native subgraph contains eleven objects: the nine-object v3 component,
the original callback observer, and one explicitly test-only ordinary HIA
delegate. Four original raw HIA terminals are separately qualified, sealed
and linked. All fifteen complete object texts and metadata are checked in
both ELF64 and ELF32 images; only declared REL32 call relocations may change.
The existing 24-object/1024-record gate and fixed 65536-byte stack policy
remain unchanged. Boot code, witnesses and user stimulus remain assembly.

A PASS campaign has one PC and one Q35 boot. Each has fifteen actual SYSCALLs
and fourteen actual user returns. SET_GS occurs first; a subsequent SYSCALL
must preserve that user GS while active kernel GS remains the fixed descriptor.
Later SET_FS, high-number/option low-32-bit selection, same-base SET, zero SET,
range errors, non-158 routes and unsupported SET options are included.

The non-TLS delegate is a test stimulus. It supplies a fixed value for number
39, ENOSYS for other nonterminal delegation, and 16 for number 60. It is not
the complete default syscall bridge. There is no exit_publish call or
descriptor cleanup claim. After terminal finish the sidecar is TERMINAL;
a separate CPL0 route reentry must return -108 with all frame, sidecar,
runtime and hardware state preserved. It is not an extra user SYSCALL.
The terminal runtime retains phase12; no complete process exit is claimed.

The expected raw frame comes independently from the fixed user-program
constants and the linked user_after symbol, including RCX=user_after,
R11=514 and RSP=0x40002f40 (the default 3904-byte stack offset). Every byte
of fourteen 192-byte user return records and the final counter14 is compared,
including legal mapped FS/GS reads, preserved GPRs, flags and selectors.
Captured input frames are never their own expected values.

Both witness calls pass the callback's actual RSP explicitly as their second
scalar argument. Exact linked instruction bytes bind MOV RSP to RSI and both
calls. The helper stores that scalar without addressing its caller's frame.

Five complete 4096-byte sidecar snapshots, four complete 512-byte runtime
snapshots and five complete 160-byte frame snapshots are retained per call.
Actual hardware is read before route, after route, after finish and after
terminal reentry or normal completion. Whole frozen work, initialization,
generation and entry serial transitions are modeled independently.

The fixed configuration page at physical 0x600000 is supervisor RO/NX through
both low and high aliases, with CR0.WP enabled. Every one of the 3072 page
table entries is checked, then every mapping is walked. Only present-entry
architectural A and writable-leaf architectural D changes are allowed.
A read-only leaf gaining D is refused. No user mapping aliases sidecar,
runtime, kernel descriptor, syscall stack or protected configuration.

This is one retained task, one BSP, with maskable interrupts excluded.
NMI/nested entry, migration, SMP, task creation/scheduler authority, recovery
from partial hardware writes, arbitrary user TLS mutation and production
hardware remain outside this result. The separate 119-object merged layout
is only static placement and is not selected by this fixture.

Build the original callback observer, the v3 capture subgraph and the four
raw terminals with their frozen producer qualifications, then run:

```sh
python3 -I -S -B tests/disk_init_tls_callback_v3_capture_build_support.py \
  --callback-report CALLBACK_V3/report.json --observe-report OBSERVE/report.json \
  --output CAPTURE_NATIVE
python3 -I -S -B tests/test_disk_init_tls_callback_v3_capture.py \
  --native-report CAPTURE_NATIVE/report.json --transport-report TRANSPORT/report.json \
  --qemu QUALIFIED_WRAPPER --qemu-binary QUALIFIED_QEMU --output CAPTURE
python3 -I -S -B tests/test_disk_init_tls_callback_v3_capture.py \
  --verify CAPTURE/report.json
```

Saved-byte corruption controls execute no subjects and add no guest boots.
The full saved verifier rechecks sources, all objects, metadata, gate bytes,
tools, decoder identity, all captured bytes and all negative controls.
