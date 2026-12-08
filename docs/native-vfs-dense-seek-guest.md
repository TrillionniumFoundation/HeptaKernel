# Native dense seeks after actual file exec

The separate dense-seek guest executes the new `SEEK_DATA` and `SEEK_HOLE`
provider through the unified HIA VFS router after an actual file-backed exec.
It retains the existing native capture, checked subviews, sealed object
admission, private staging arena and selected-frame return. The original
unified-router and descriptor-replacement guest profiles remain unchanged.
Full Linux acceptance remains **HOLD**.

The native provider's standalone contract and host qualification are recorded
in [native dense seek syscalls](native-vfs-dense-seek-syscalls.md). This page
adds actual guest composition evidence for that bounded dense RAM-file model;
it does not supply a sparse extent map or arbitrary filesystem equivalence.

## Fixed workload and real Linux counterpart

The new profile derives its own copy of the original unified guest. It replaces
six post-exec `F_GETFD` probes and the final zero-length positional write with
seven seek operations. Those replaced operations remain covered by the
unchanged original profiles. No original test source is edited in place by
the external test command: derivation occurs in an isolated copied workspace,
with every original and derived byte sequence retained.

The resulting static ELF is **3504 bytes**, below the unchanged **3840-byte**
file-exec admission bound. It retains **35 syscall sites** and **73 raw
captures** per positive guest. All incoming syscall numbers retain the
existing nonzero high32 test pattern. The original full-width successful
seek to **4294967309**, cursor restoration, mixed sequential and positional
I/O, open/dup/close and executable-pin workload remain present.

| Phase | Actual operation | Required result |
|---|---|---:|
| 40 | FD2, offset 0, `SEEK_DATA` | 0 |
| 41 | FD2, offset 0, `SEEK_HOLE` | 6 |
| 42 | FD2, offset 6, `SEEK_DATA` | -6 (`ENXIO`) |
| 43 | FD2, offset 6, `SEEK_HOLE` | -6 (`ENXIO`) |
| 44 | FD2, offset 2, `SEEK_DATA` | 2 |
| 45 | Independent FD4, offset 0, `SEEK_CUR` | 3 |
| 71 | FD2, offset 8, `SEEK_DATA` after later writes | 8 |

The initial beta length is six bytes. Requests at EOF must fail without any
state change. FD4 refers to an independently opened description, so its
unchanged cursor is observed after FD2's seeks. Later writes extend beta to
twelve bytes with zero-filled bytes at offsets 8–9. The final seek treats those
bytes as data, and the final FD2 cursor is eight.

The identical ELF was also executed on the actual Linux **6.18.64** host. Its
37-call setup prefix matched the retained reference, actual `execve` entered
the same ELF bytes, all new CPL3 result comparisons succeeded, and the program
exited zero with the expected complete beta contents. This is host execution
evidence, not a claim that the separately pinned target Linux kernel was booted.

## Independent full-state observations

Before any guest execution, the Python object model derives the complete
9024-byte state history from its own operation semantics. Dense data/hole
selection uses the modeled inode length; the existing separately tested
cursor operation supplies publication and generation changes. Guest buffers
and native replies are never used to create expected state.

Each new seek has a complete before/after model receipt. It checks exact OFD
generation and cursor changes, mutation-free EOF refusals, the independently
opened description and preservation of all descriptor, inode and pin bytes.
The late request explicitly checks that the modeled inode contains two zero
bytes below EOF before requiring `SEEK_DATA` to return offset 8.

Every routed call retains the original immediate P/I/R/O observations:

- Native packet construction from immutable saved128 and namespace96.
- Native stage-in from the actual user 4096 to private arena 4192.
- Native unified routing over the complete call 224, arena 4192 and state 9024.
- Native stage-out of only the first 4096 bytes, preserving the adjacent user
  stack and the private reply 96.

Raw160 entry, saved128, all selected160 return bytes, source immutability,
guards, complete states and complete arena contents remain checked. The normal
PC/Q35 pair records **146 captures**, **132 routes**, **264 staging calls** and
**528 immediate stage records**. It executes twelve dense requests and two
independent-OFD cursor checks after actual exec.

## Normally returning incorrect-provider control

The control changes one native HIA expression so `SEEK_HOLE` chooses its
requested offset instead of EOF. It retains the complete original source,
exact one-line diff, modified source, two identical empty-PATH compiler outputs
and native object. A separately exported control provider and control router
coexist with all unchanged production objects. The observer selects the control
router only after actual exec.

On both boards, the control completes the preceding calls and returns normally
from the first `SEEK_HOLE` at phase 41. It returns zero instead of six. Because
the current cursor is already zero, the incorrect provider also omits the
required generation/cursor publication. The independent observer requires:

- Exactly the expected state differences at bytes 432 and 448.
- Exactly private reply byte 0 differing, with the full result 0 versus 6.
- Every user byte and all surrounding guards unchanged.
- A complete selected return to CPL3, followed by the ELF's own comparison
  reaching its exact `exec_bad` `UD2` address.
- The exact user exception tuple and all fifteen general registers.

A generic fault or timeout does not satisfy the control. The two control
processes each retain 42 raw captures and 36 routes, with their first production
model disagreement at phase 41. Together with the two positive runs, the
campaign contains **four actual file-exec guest executions**.

## Composition, reproduction and evidence

The production bundle contains **13 native objects, 24 ABI records and
10 declared relocations**, including the unified router, its providers,
packet constructor and staging object. All original core/transport objects and
the linked borrowed-view bundle use the existing sealed memfd admission/link
path. Complete relocated text and original source/object/tool identities are
reread. Counts are derived from the actual bundle rather than copied from an
older profile.

```sh
make test-guest-native-vfs-dense-seek \
  HEPTA_COMPILER=/qualified/core/native-compiler \
  HEPTA_KERNEL_COMPILER_DIR=/qualified/kernel \
  HEPTA_SYSCALL_CAPTURE_COMPILER_DIR=/qualified/syscall \
  HEPTA_LINK_VIEWS_COMPILER_DIR=/qualified/link-views \
  HEPTA_LINK_SUBVIEWS_COMPILER_DIR=/qualified/subviews \
  QEMU=/qualified/qemu-wrapper \
  QEMU_BINARY=/qualified/qemu-system-x86_64 \
  NATIVE_VFS_DENSE_SEEK_GUEST_OUTPUT=/new/dense-seek-guest
```

The output directory must be new. Complete originals and the exact **225-file**
source snapshot are retained in
[the dense-seek guest evidence](../validation/native-vfs-dense-seek-guest-20261208/).
The snapshot combines the original 220 guest-frozen inputs with five additional
provider sources frozen by the nested native builder. The source snapshot
includes the separately integrated provider/router
dependencies, rather than suggesting the two-file guest commit alone contains
the full tested kernel composition. Every archived file was reread and checked
against the indexed size, digest and original permission mode.

The accepted scope remains exclusive eight-descriptor/two-inode RAM state,
one already mapped 4096-byte user page, retained separate exec/exit ownership
and the existing assembly bootstrap/transport. General ownership, faultable
user copying, persistent storage, sparse extents and complete Linux semantics
remain open. The status-flags provider is present in the bundle, but this
particular guest does not exercise its new `F_GETFL`/`F_SETFL` commands.
