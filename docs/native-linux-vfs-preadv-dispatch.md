# Native positional vectors through the common Linux VFS entry

The common native HIA entry now routes Linux x86-64 syscall numbers **295
(preadv)** and **296 (pwritev)** to the independently qualified positional
vector composition. The native bundle has **20 objects, 44 ABI records and
28 external call relocations**. Those counts were observed by the locked
native prelink gate and are asserted by the production builder.

This is a bounded VFS implementation. It retains a stable 4096-byte user
window, two RAM inodes, eight descriptor/OFD slots and the existing execution
pin. Whole-Linux acceptance remains **HOLD**. The host campaign below does
not claim guest execution or general faultable user copying.

## Public roots and routing

The entry export remains `native_linux_vfs_dispatch`, with a genuine u64
return and three disjoint mutable root descriptors:

| Root | Length | Contract |
| --- | ---: | --- |
| Saved request | 224 | Normalize only the high32 bits of the syscall-number word from its signed low32 value. Preserve all other bytes, including full R10 and R8. |
| Arena | 4192, 33264 or 33272 | Exact accepted lengths; all other lengths are refused before reading any root payload. |
| Canonical state | 9024 | Existing 8992-byte ownership graph and 32-byte execution pin. |

| Operation | 4192 | 33264 | 33272 |
| --- | --- | --- | --- |
| Existing scalar, sequential, positional scalar and descriptor routes | Original spans | Original spans; added scratch preserved | Original spans; added scratch preserved |
| `readv` / `writev` | `-EIO`, before arena/state access | Exact 33264-byte child view | Exact 33264-byte child view; final 8 bytes preserved |
| `preadv` / `pwritev` | `-EIO`, before arena/state access | `-EIO`, before arena/state access | Full 33272-byte positional vector arena |

The entry checks the sequential vector extent before deriving its child
view. It cannot blindly borrow 33264 bytes from the 4192-byte legacy arena.
The positional route checks 33272 before calling its provider. Both provider
results pass through the existing signed-u32-to-u64 conversion, preserving
full64-bit Linux errno results.

The first 4096 arena bytes remain the staged user page. Bytes 4096..4191 are
the existing reply area. Positional vector scratch begins at 4192; its exact
layout and admission sequence are documented in
[native-vfs-preadv-composition.md](native-vfs-preadv-composition.md).
No scratch is borrowed from the request, canonical graph or execution pin.

## Native composition and exact provider reuse

The positional builder independently compiles its four original objects:
adapter, owner, iovec planner and positional RAM provider. The common builder
requires the owner and iovec objects to be **byte-identical** to the objects
already built for ordinary vector I/O. It retains both compile receipts and
links the existing definitions once.

Only these two additional objects enter the common bundle:

- `native_vfs_preadv_syscalls`, emitted by the separately locked native
  disjoint-range compiler;
- `ram_file_positional`, a named wrapper over the unchanged
  `vfs_ram_file_pwrite.hepta` body, emitted by the locked view compiler.

The existing sequential provider supplies zero-count FD/mode/graph/pin
admission. The old owner, vector planner and RAM target bodies remain
unchanged. The common router is compiled twice by the locked subview compiler.
Neither Python nor assembly orchestrates the new target I/O sequence.

The gate, ABI inspector and linker consume the same sealed object bytes.
Complete relocated text is compared against loaded native text before
calling production or control functions. The 24-object gate and its lock
are unchanged.

## Linux arguments and publication

R10, request byte 64, contains the full signed64-bit offset. R8, byte 48,
remains ignored for native x86-64 positional vector calls. Syscall-number
normalization is independent of those argument words.

Negative offset is rejected before FD validation. Nonnegative offsets then
follow FD/mode admission, graph and execution-pin checks, complete iovec
import/range validation, and nonzero logical-total overflow checks. These
precede transfer and append-position selection. Zero-count calls still
validate the descriptor and execution constraints.

Every positional call preserves all first 768 canonical bytes, including
every FD/OFD cursor and generation. Successful `preadv` preserves all
canonical state. `pwritev` can update the selected inode while leaving shared
descriptions untouched. O_APPEND uses the existing positional provider
semantics and still observes the pre-transfer offset/total checks.

The host tests interleave both vector families with scalar I/O, seek,
descriptor duplication/replacement, status flags, close-range and close.
They reuse the same three native addresses and dirty scratch, including
switching back to the old 33264-byte vector layout after a positional call.

## Actual host qualification

The new campaign passed on the recorded Linux 6.18.64 host. Every ordinary
native call retains its full64-bit return and all six complete before/after
root images in `native-calls.bin.gz`. The entire stream is reopened and parsed.

| New host group | Actual native calls |
| --- | ---: |
| Positional directed cases across four raw syscall high words | 696 |
| Positional deterministic randomized cases across four high words | 1400 |
| Positional pin/error-priority cases across four high words | 288 |
| Existing readv/writev, both vector arena lengths and two high words | 1780 |
| Existing routes, all three arena lengths | 12648 |
| Root shapes, damaged graphs/pins and unsupported numbers | 169 |
| Persistent mixed shared-OFD history | 36 |
| Common-entry calls paired with actual raw Linux syscalls | 134 |
| **Complete recorded calls** | **17151** |

Positional and sequential vector results are compared with both an
independent Python object/iovec model and orchestration of separately
Core-compiled unchanged providers. The latter predicts every private scratch
byte. Existing routes are compared with their original Core implementations
and existing independent model expectations.

The 134 Linux comparisons use the unchanged PIE C transport and explicit
raw `syscall` registers. Linux receives canonical syscall numbers; native
common-entry requests also carry nonzero high syscall-number bits.
Comparisons include full64-bit return, the complete file, all 4096 user
bytes, and the original and duplicate FD's shared cursor. This is execution
on the recorded host kernel, not the retained pinned Linux source release.

A further **45 separate bounded processes** passed real PROT_NONE or
read-only-page checks. These cover exact starts/ends, protected FD/OFD pages,
read-only read state and write-user data, table overlap and partial prefixes.
Short vector arenas and unsupported numbers use inaccessible arena/state
roots. Invalid lengths use inaccessible roots throughout. Negative offsets
also run with the whole arena and state inaccessible.

All **nine compiled wrong implementations** returned normally and were
detected: omitted preadv/pwritev routes, zero-extended errno, RCX used as
offset, truncated R10, R8 folded into offset, a positional cursor write,
an old vector call's final-eight-byte write, and an old scalar route's
scratch write. Cursor and scratch controls preserve the syscall return;
their detection depends on observing the storage contract.

All 90 new-host source inputs were reread unchanged. The common HIA source
SHA-256 is
`9906ae97af697569087437344581d03a678b6869b435e3ea06b0eb7c13280cba`;
the builder is
`51c67d967855436f501c306d8e84d9f08a08d60442d815f2b8395284ff4ce0d4`.
The complete new-host report is
`b40ea564983a82874c3f4591cf65e2e7d726c20c51c4c3c339b71ec536a77d66`.

## Existing complete host regressions

The original two host targets passed against the same 20-object bundle:

| Target | Preserved campaign |
| --- | --- |
| `test-linux-vfs-dispatch` | 4336 directed calls; 282 persistent mixed calls; 282 actual Linux calls; original guards and child-supervisor controls; 33 detected compiled runtime controls; 5 expected compiler refusals |
| `test-linux-vfs-iovec-dispatch` | 890 vector calls; 4216 extended-arena old-route calls; 23 persistent mixed calls; 14 shape cases; 9 protected processes; 3 detected compiled runtime controls |

The old host control linker includes the two exact positional object hashes
in its 19 retained provider objects before replacing the router. Semantic
expectations and controls are preserved. Input freezing includes positional
provider sources. The old vector host's report no longer describes its two
tested arena sizes as the only sizes globally accepted.

The [host evidence directory](../validation/native-linux-vfs-preadv-dispatch-20261209/README.md)
retains all 3110 original files: objects, compiler output, linked libraries,
raw observations, Linux inputs/outputs, protection fixtures, control sources,
logs and the four exact HIA compiler executables. All 103 distinct source
bindings across the initial build and three host campaigns agree and were
reread. The complete archive is 12120724 bytes, SHA-256
`50ecd60ac9e2a23127d5a549463d9f4dd1a142eda69bc5fde47899c8b6e0f10f`.

## Reproduction and guest evidence

After independently qualifying the Core, view, subview and disjoint locks:

~~~sh
make test-linux-vfs-preadv-dispatch \
  HEPTA_COMPILER=/absolute/path/to/native-compiler \
  HEPTA_LINK_VIEWS_COMPILER_DIR=/absolute/path/to/link-views-compiler \
  HEPTA_LINK_SUBVIEWS_COMPILER_DIR=/absolute/path/to/link-subviews-compiler \
  HEPTA_LINK_DISJOINT_COMPILER_DIR=/absolute/path/to/link-disjoint-compiler \
  NATIVE_LINUX_VFS_PREADV_DISPATCH_HOST_OUTPUT=/fresh/output/path
~~~

Run `test-linux-vfs-dispatch` and `test-linux-vfs-iovec-dispatch` with the same
compiler arguments for the complete existing host regressions. Their output
variables remain separate.

Actual guest evidence is recorded separately. The existing write-user,
replacement and readv/writev guest targets also passed all 22 original
PC/Q35 cases against this bundle. Write-user control and old-vector control
combinations reach the unchanged gate's 24-object limit. The common guest
driver's input enumeration includes positional source paths; no target
code or guest semantic expectation changes are required for those regressions.


## Main integration qualification

The [actual main Make campaign](../validation/native-vfs-preadv-main-guest-20261209/README.md)
passes all six PC/Q35 cases with 258 current frozen source inputs. It retains
the complete workspace and run originals, invocation inputs and compiler
executables. The earlier ENOSPC attempt is retained separately and has no
guest execution credit. The original guest source review records its two
one-line input differences; the new main execution covers the current files.
