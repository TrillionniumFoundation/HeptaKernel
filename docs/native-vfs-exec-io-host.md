# Native I/O with execution pins: completed host evidence

**Historical checkpoint:** this document preserves the host-only result and
failed guest attempt at `1ac4905`. A later campaign corrects the isolated
fixture contract and qualifies actual PC/Q35 execution; see
[native execution-pin I/O after file exec](native-vfs-exec-io-syscalls.md).
The failure and artifacts described below retain their original status.

`src/x86_vfs_exec_io_syscalls.hepta` has completed native **host** qualification
for a saved 128-byte register view, an already mapped 4096-byte user window and
the complete 9024-byte canonical file/exec state. The ordinary Core compiler
produced 59,091 bytes of executable text. The source has 41 functions and 179
blocks, including the previous 38-function I/O closure unchanged.

This document records completed work. **The new entry has no qualified guest
integration.** The single attempted PC run failed before reaching the new I/O
entry. No Q35 run or guest fault/control case completed. Full Linux acceptance
remains **HOLD**, and this slice does not establish general user-memory copying,
concurrent mutation, SMP publication, positional I/O, or a combined native openat
and exec path.

The previously published 8992-byte I/O implementation and evidence are unchanged.
Its published commit is `13571cfa276bc3431273e5eb41f1903e292a0dd3`.

## The additional state contract

The new entry preserves the existing order of checks: exact view lengths, full
syscall number, FD routing and permissions, fixed user-window admission, then
the complete canonical FD/OFD graph. Before any data or epoch store it adds two
read-only checks:

1. The execution pin has the expected magic, a positive execution epoch, an
   active inode in `0..2`, and the expected inode version. An inactive pin must
   have version zero.
2. None of the eight OFDs may hold write access to the active inode.

The second check is an explicit strengthening of this profile's internal state
contract. The older `exec_pin_valid` helper checks pin identity and version; it
does not itself check for writable OFDs. A canonical graph containing a matching
pin and an active writable OFD is therefore refused here as inconsistent internal
state with **EIO**. This is not a claim that Linux `write` returns ETXTBSY for that
constructed state.

An ordinary write through a read-only FD still returns **EBADF** during FD
routing, before user admission or either pin check. Invalid user arguments keep
their earlier admission result. After canonical validation, malformed pin state
or an active writer is refused before zero-transfer decisions or publication.
This also means an inconsistent profile is refused on an otherwise empty I/O
operation.

The last 32 bytes are never written by this entry. Reading the active inode may
advance the shared OFD epoch and cursor while preserving the inode and pin
versions. Writing another inode may update that inode and its OFD, while leaving
all pin bytes unchanged. These statements require the fixed mapped user window,
live disjoint views and exclusive state ownership throughout the call.

The public result remains a signed errno encoded in `u32`, or a count from zero
through 4096. It is not a Core success/status result. Shape or internal refusal
is `u32(-EIO)` and an unsupported full syscall number is `u32(-ENOSYS)`. This
bounded transport does not establish a general `ssize_t` interface.

## Completed native host campaign

The retained successful run is `exec_io_work/host-v2`. It compares the complete
9024-byte state and complete 4096-byte user window for **3195 cases**. Every
refusal is checked for unchanged data/state, and every case checks that the
32-byte pin remains unchanged.

| Group | Cases |
| --- | ---: |
| Pin identity combined with I/O modes, append, position and counts | 1728 |
| Every FD with selected OFD/inode identities | 288 |
| Writers throughout the complete eight-OFD graph | 192 |
| Pin fields combined with error precedence | 224 |
| Register width, window and permission order | 480 |
| Canonical-field perturbations before pin admission | 160 |
| Pin epochs and file-position error order | 108 |
| Unsupported full syscall numbers | 8 |
| Incorrect view shapes | 7 |

The comparison invokes separately compiled original native code. The report
records **3180 FD-route calls, 2072 user-admission calls, 1663 original canonical
validator calls, 1644 original pin/writer-helper calls and 1107 calls to the
previous I/O entry**. Those counts describe stages within the 3195 cases and are
not additional cases.

The original kernel-profile `exec_pin_valid`, `exec_writable` and their six pure
read helpers are retained byte-for-byte behind a small result-transport wrapper
for the host oracle. Their emitted host-executed text is retained in the archive.
The production entry uses precisely recorded typed state-view adaptations of
those predicates. The original canonical owner is also retained behind a
validator-only wrapper. The source-binding report records all substitutions and
the inherited I/O closure's hash.

A further **30 protected-memory calls** passed. They include exact start/end
boundaries, inaccessible buffers on early refusal paths, inaccessible user pages
for zero/EOF/error results, a wholly inaccessible pin page when an earlier check
must reject, and successful active-inode reads and other-inode writes with the
pin page physically read-only.

All **11 compiled controls** were detected by a normal native return and an
observable disagreement. They exercise omitted pin/writer checks, omission of
the eighth OFD, the wrong active-inode field, missing active/inactive version
checks, EIO incorrectly replaced by ETXTBSY, a store into the pin on publication,
a zero-count bypass, and pin checks incorrectly moved before FD/user admission.
Compiler refusal, crash or timeout does not count as a detected control.

The same successful host run also performs **432 raw Linux read/write calls**
and compares them with actual calls to the new 9024-byte native entry. That
comparison uses an inactive pin, observes all pin bytes and preserves the
complete user and canonical comparison from the earlier I/O test. It qualifies
only this inactive-pin comparison; it does not supply active-exec guest evidence.

Each host object was compiled twice with empty PATH and matched byte-for-byte.
The report verifies object/shared-object text equality, rejects undefined
symbols, and rereads its 29 source/compiler inputs and execution-tool identities.
Artifact collection additionally rechecks the retained source/object/shared
hashes and text sections without executing any target code.

## Retained development failures and incomplete guest work

The first host campaign reached the same successful differential, protected and
Linux stages, but two error-order control fixtures reused block parameter names.
The compiler rejected those generated control sources. Their original sources,
return codes and output files are retained. Correcting only the fixture names
produced the complete `host-v2` PASS; the production HIA source did not change.

Other development originals are retained with no additional qualification
credit: a prototype reporting call passed bytes where an object path was
required; an initial 3933-byte ELF fixture exceeded the existing 3840-byte image
limit; and a Linux-only prototype executed a 3603-byte test ELF successfully.
That Linux-only user program is not evidence of the new HIA entry executing in
a guest.

The incomplete guest harness also completed its Linux-only reference for its
3605-byte ELF before the PC attempt. That reference checks the 37-call setup,
actual Linux exec, the program's own checks and final file bytes. The corresponding
HIA guest attempt failed, so this reference receives no new HIA guest credit.

The attempted PC guest successfully published an executable image and then
failed the original capture fixture's stack-canary check at the first syscall
from the new program. Its raw stream contains 39 capture/context records,
38 admitted saved frames and selected returns, one actual exec publication and
one new-program startup witness. The stream ends with `A/H/U`; the last saved
frame was not admitted. The new I/O observer file is **zero bytes**. QEMU exited
with status 35 and the harness report is **FAIL**.

The new test ELF had moved its own stack canary while the original capture
fixture still checked the previous address. The proposed fixture correction was
not applied. Five unfinished guest source/fixture files are preserved as
development originals. They are not part of the completed host implementation's
qualification, and the PC attempt, absent Q35 run, and unexecuted fault/control
cases receive **zero qualified guest credit**.

Further compilation and execution of this 9024 guest work was stopped by an
automatic safety review. Subsequent work was restricted to reading existing
artifacts, checking hashes/text sections, compression and this evidence-based
description. No additional target execution was performed during collection.

## Artifact identities and custody

The authoritative report, artifact review, complete original-byte archive,
manifest and custody receipt are stored under
`validation/native-vfs-exec-io-host-20261207/`.

| Completed artifact | SHA-256 |
| --- | --- |
| Production HIA source | `e3f2846f2a8bc9c3cb0d343831a12c165134d83da211c280f6a0d028a506ccbf` |
| Successful host report | `4dcda5c3f1161a86d0429192c1811d1187f50b17c3b1444c212ac5129dc25bd4` |
| Native object | `e469b63dcd873b655aa9cf633975374c7b6c8bde46a1a4f72a0c2763f9316dba` |
| Executing shared object | `1c64364afc2a8b7e392643c7a723f9c88b0a10a43aef292f58919d16a7d3449e` |
| Native text, 59,091 bytes | `aa7e1f6925ac477fcf978b6432ab24dc0dae05865093d7883e9266776f4f6917` |

The manifest distinguishes the completed host inputs and emissions from all
development originals. The custody receipt records the static reread performed
during collection and gives no new native-call or VM credit to that reread.
