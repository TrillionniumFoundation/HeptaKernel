# Direct native writes without whole-page staging

`src/x86_vfs_write_user.hepta` links the unchanged sequential owner to a
native entry that receives the actual user-window view. It avoids the prior
transport's unconditional full-page input copy and output copy. Refused and
zero-length writes do not read the user window; a successful write reads only
the bytes consumed by the retained owner.

This document qualifies the host composition. Recovering faults within the
required source bytes, general user copying and complete Linux compatibility
remain open. Full Linux acceptance is **HOLD**.

## Entry and preserved owner semantics

```text
native_vfs_write_user(request: mutbuf, user: mutbuf, state: mutbuf) -> u64
```

The three independent roots have exact lengths **224 / 4096 / 9024 bytes**.
The request starts with saved128; its remaining 96 bytes are retained without
change. The state carries the existing descriptor/OFD/inode graph and the
32-byte execution pin. All external roots must be stable and disjoint.

The entry rejects malformed root lengths before payload access. On a correctly
shaped request, it canonicalizes the syscall number from its signed low 32
bits and accepts only write number 1. A checked, read-only subview selects
exactly saved128 for the existing owner. The user's complete 4096-byte view
and complete state are passed directly. The owner's 32-bit count/errno result
is sign-extended into the public 64-bit result. The request's only allowed
mutation is number canonicalization in bytes 4–7.

The imported `vfs_exec_io_syscalls` body is unchanged. It retains descriptor
and permission admission, numerical user bounds, the 4096-byte request limit,
complete graph and pin validation, the active-writer invariant, shared-cursor
headroom, mapped-window admission and then capacity/generation admission.
After all admission succeeds, it zeroes any new file hole, copies the consumed
source prefix, updates inode size/generation and advances the shared OFD
cursor/generation. The execution pin is not changed.

The numerical source address remains an offset within the fixed logical
window `[0x600000, 0x601000)`. The host test supplies a separately located real
view with that byte-for-byte logical meaning. Its protected-memory cases
deliberately leave unused real pages inaccessible. Caller-established mapping
and ownership remain requirements for every byte the operation actually uses.

The complete **requested** mapped range is checked before the capacity-limited
amount is calculated. For example, a two-byte request from logical offset
4095 is refused even if only one byte would fit in the RAM file. A valid
4096-byte request with only three bytes of file capacity left consumes three
source bytes. This preserves the existing owner's bounded contract.

## Native build custody

`tools/build_hia_vfs_write_user.py` compiles the owner under the separately
locked borrowed-view compiler and the entry under the checked-subview
compiler. Native prelink admission records **two objects, three ABI records
and one relocation**. It verifies the source-bound owner body, repeated
empty-PATH output, immutable sealed memfd inputs and complete relocated and
loaded text.

| Artifact | SHA-256 |
| --- | --- |
| Direct-entry source | `0e863ed6ad446c0488e15ff2b688bf95e15c6655bcc4a0b0c96bd1e7c9f2c16b` |
| Entry object | `b70bbb6f4cf8a6c298807f7859f38edad3f1e6e62878a37697624b8b8b4f2f42` |
| Retained owner object | `26a1f7d929c568be19607a632ec180cb25a9fb266aad3111b027f3f48cc753b0` |
| Linked host object | `5f204680862b804b901cf94568edf743af299fdff5c73813d6b00c2b988aa4a7` |
| Complete loaded text | `1a5923039a97c437eeb5b5ef658a53fe33c88e9405f7d61c49b6b39f505ddc7e` |

## Host qualification

The final `native-vfs-write-user-host-r2` campaign is **PASS**. Its
[complete original evidence](../validation/native-vfs-write-user-20261208/)
retains both host attempts and both earlier build attempts without changing
their recorded outcomes.

| Final campaign observation | Count |
| --- | ---: |
| Complete independent byte-graph/state comparisons | 2057 |
| Above cases also compared against a separately compiled original Core owner | 2018 |
| Persistent calls using the same three native addresses | 160 |
| Actual Linux writes with result, cursor and complete file-byte checks | 288 |
| Protected-memory calls | 56 |
| Normally returning compiled incorrect controls detected | 10 |
| Deliberately eager user-read control detected by exact SIGSEGV | 1 |
| Host campaign guest executions | 0 |

The independent oracle decodes the canonical byte graph, calculates with
unbounded Python integers and constructs the complete expected state. It
checks descriptor permissions, append, sparse-hole zeroing, capacity,
nonidentity descriptor/OFD/inode placement, aliases, execution pins,
generation exhaustion, numeric and mapped bounds, signed-low32 numbers,
exact root lengths and crossed error precedence. Every directed call checks
all three complete roots and six canaries. The separate original-owner
comparison uses newly cloned state and the ordinary Core compiler.

The persistent trace uses shared aliases and independently opened descriptions
on both represented inodes. The same three root addresses survive all 160
calls, and each complete result is checked before feeding the new state into
the next call. Its deterministic seed is 202612080901.

The 288 actual Linux `write` comparisons run on host kernel **6.18.64**. They
cover access modes, append, file sizes, starting cursors, zero/nonzero counts
and high register bits. Every comparison checks the full resulting file,
cursor and unchanged source bytes. Linux cases stay within the RAM file's
capacity; Linux itself is not modified to imitate a 4096-byte filesystem.
Finite generation behavior and the fixed logical window remain separate
profile rules.

### Protected user memory

The 56 guarded calls include:

- Nine malformed-shape calls with all payloads inaccessible.
- Three early number/FD refusals with both user and state inaccessible.
- Twenty-eight error/zero-length calls with the entire user window
  inaccessible, at exact start/end request/state boundaries and with the
  state physically read-only.
- Twelve positive or zero-length calls with the complete user source
  physically read-only, proving that the path does not copy back to it.
- Four successful writes whose logical 4096-byte user view straddles two
  physical pages, with one page inaccessible and the other read-only.

The four partial mappings specifically execute a write from logical byte
4095 with an inaccessible preceding page; a three-byte capacity-limited
prefix of a 4096-byte request with an inaccessible following page; a one-byte
capacity-limited prefix at logical offset 500; and a one-byte append at the
end of the file. Request/state results and all source backing bytes are
checked after protections are restored. These tests establish that unused
pages are not accessed; they do not recover a fault in a required byte.

The ten normally returning controls narrow errno, omit number normalization,
pass an incorrect saved-view length, omit the write route, suppress the
owner result, ignore the source offset or append flag, omit hole zeroing or
OFD generation publication, or publish a zero-byte write. Every control is
separately compiled and linked before its incorrect full result is detected.

An eleventh control injects a user load before descriptor admission. The
production case returns `-EBADF` without touching inaccessible user memory.
The compiled eager-read control reaches a unique worker marker and then
terminates with **SIGSEGV (-11)**. That deliberate fault is recorded
separately from the ten normally returning detections.

## Preserved development attempts

The initial standalone build records compiler exit 2. The second build uses
distinct result-variable names and succeeds. The first host campaign passes
its production comparisons, protected-memory calls and Linux comparisons,
then a proposed control that removed the imported call is refused by the
compiler. The final host campaign retains that call in its result-suppression
control and completes all controls. Production entry, owner, linked object
and loaded-text identities are identical across the two host attempts.

The failed reports remain failed in the archive. Repeated production checks
are not added together as new coverage.

## Reproduction and remaining scope

```sh
make test-vfs-write-user \
  HEPTA_COMPILER=/path/to/core/native-compiler \
  HEPTA_LINK_VIEWS_COMPILER_DIR=/path/to/link-views-compiler \
  HEPTA_LINK_SUBVIEWS_COMPILER_DIR=/path/to/link-subviews-compiler \
  NATIVE_VFS_WRITE_USER_OUTPUT=/path/to/fresh-output
```

This path removes unnecessary source access from a bounded direct-write
transport. It does not provide recoverable kernel faults, SMAP handling,
general mappings, multi-process ownership, concurrent descriptor lifetimes,
partial publication after a real fault, or complete `write(2)` compatibility.
Its host receipt is separate from guest execution and remote CI outcomes.
