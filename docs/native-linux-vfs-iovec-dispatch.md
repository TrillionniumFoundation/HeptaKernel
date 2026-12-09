# Native vectored I/O through the common Linux VFS entry

The common `native_linux_vfs_dispatch` now routes x86-64 `readv` and `writev`
to the [native HIA vector adapter](native-vfs-iovec-composition.md). The complete
file-effect path is HIA: the adapter calls the unchanged canonical owner, vector
planner, RAM provider and sequential admission provider. The existing router
still uses the checked-subview compiler. Only the new adapter needs the separately
locked [static disjoint sibling-view profile](native-hia-static-disjoint-views.md).

The retained [host evidence](../validation/native-linux-vfs-iovec-dispatch-20261209/README.md)
and [actual-exec guest evidence](native-vfs-iovec-guest.md) qualify this bounded
composition. Full Linux acceptance remains **HOLD**. Boot, observation and other
assembly fixtures remain explicit; this is not an all-HIA kernel claim.

## Interface and publication

| Root | Exact size | Meaning |
| --- | ---: | --- |
| Mutable request | 224 | Saved register working copy and the existing open namespace |
| Legacy arena | 4192 | User-page staging plus the private 96-byte reply |
| Extended arena | 33264 | The same 4192-byte prefix followed by private vector transaction storage |
| Mutable state | 9024 | Complete 8992-byte canonical graph and the 32-byte executable pin |

The request and state lengths must match exactly. The arena accepts exactly one
of the two listed lengths. A malformed root shape returns full-width `-EIO`
before payload access and leaves every supplied byte unchanged. Once shape
admission succeeds, the existing signed-low-32-bit syscall normalization changes
only request bytes 4–7. The new routes require the extended arena; a vector call
with the legacy arena returns `-EIO` after normalization without accessing arena
or state storage. Unsupported numbers retain `-ENOSYS` without touching either
payload root, including when both roots point to real inaccessible pages.

The fourteen previous routes accept either arena shape. They retain their exact
original provider views, and every byte after offset 4192 remains unchanged.
The new adapter receives a read-only view of all 224 request bytes, the entire
extended arena and all 9024 state bytes. Its encoded u32 result is explicitly
sign-extended to the public u64 result. The original raw capture remains separate
from the normalized working request.

The three external allocations must be stable and mutually disjoint. The user
addresses represented inside the request refer to the fixed 4096-byte window
starting at `0x600000`; private arena storage is not additional user memory.
This interface does not implement arbitrary mappings or fault recovery.

The adapter first applies the retained descriptor/mode/pin admission, prepares
the canonical owner, imports and snapshots the vector descriptors, and computes
the admitted prefix. It runs the RAM operation and validates its staged reply
before committing canonical state. A successful read then publishes the prepared
user-page preview. The original owner controls shared OFD cursors and append
positions. The vector planner controls import order, descriptor overlap and
positive-prefix behavior. No provider body is rewritten for this composition.

## Native object boundary

The production host bundle contains **18 objects, 37 ABI records and 21 external
call relocations**. The four additional objects are the vector adapter plus its
owner, vector-plan and RAM imports. The sequential admission import resolves to
the existing sequential provider already in the bundle.

Every object is compiled twice by its locked native HIA compiler. Compiler output
hashes are bound to sealed immutable memfds before the native 24-object gate and
linker consume them. The gate retains exact typed ABI admission. The observer
checks all linked text bytes, accounts for each declared relocation, and checks
the complete loaded text. The production builder asserts all three exact counts
above and rechecks source and tool identities after building.

The guest adds the existing packet and staging objects, producing **20 objects,
40 ABI records and 21 external relocations**. The guest staging entry retains its
4192-byte ABI. Only the common router receives 33264 bytes. Both complete arena
snapshots and the neighboring user-stack bytes are observed. The two guest
control bundles append separate compiled adapter/router pairs and are admitted
as 22 objects, 58 ABI records and 39 external relocations.

## Host qualification

Both Make targets completed successfully against the final source inputs:

| Extended-arena campaign | Actual calls |
| --- | ---: |
| Independent vector-model cases, each with zero and nonzero high syscall bits | 890 |
| Existing exact-shape calls repeated with the extended arena | 4216 |
| Persistent mixed scalar/vector/descriptor history | 23 |
| Malformed root shapes and legacy-arena vector refusals | 14 |
| Real start/end guard pages and inaccessible refusal payloads | 9 |
| Normally returning compiled incorrect routers detected | 3 |

The vector cases compare the full u64 result, all request bytes, all user bytes,
the full canonical state and pin, and the unchanged private reply. The independent
Python object/vector model establishes visible semantics. A separate direct call
to the native adapter checks every private scratch byte against the common route;
that additional comparison deliberately shares the adapter algorithm and is not
described as an independent algorithmic oracle. The guest separately uses Python
composition of independently compiled original Core providers to predict scratch.

The mixed history keeps the same three native addresses across open, duplication,
independent OFD allocation, seeks, vector reads/writes, append changes, positional
scalar I/O, descriptor replacement, range CLOEXEC, partial progress and final
closure. The vector operations also have independent visible-state expectations;
the old operations agree with both the object model and original Core providers.

The three new compiled controls omit `readv` routing, replace the vector return
with zero, or overwrite byte 4192 during an old route. Each compiles, passes
native admission, links and returns normally. Each is detected by full result or
buffer comparison. Protected calls check every accessible byte outside each
root as well as the complete roots; inaccessible refusal cases must avoid payload
access entirely.

The complete prior host campaign was also rerun with the new 18-object bundle:
**4336 directed comparisons**, including **4081 independent-model comparisons**;
**282 persistent calls**; **81 protected-memory calls**; and **282 actual Linux
6.18.64 calls** with **4512 additional descriptor/file observations**. All **33
compiled returning controls**, **5 invalid-loan rejections** and **2 real parent
supervisor failure cases** pass. The supervisor cases receive no HIA control
credit. The old control harness initially retained its former object-count check;
the final harness explicitly binds the paths and hashes of all four new objects.
The original failed diagnostic report and logs remain in the final archive.

The archive retains all **1554 original files**, including the complete native
objects, controls, source snapshots, toolchain binaries and full before/after
root bytes. All members were read back and rehashed, and all **76** combined
frozen host source inputs matched after execution.

## Actual guest and Linux execution

The [new guest campaign](native-vfs-iovec-guest.md) has six actual PC/Q35 runs:
two production runs, two normally returning wrong-result controls and two
normally returning half-scatter controls. Production observes **146 raw captures,
132 common routes and 40 vector calls**. Each control reaches the exact expected
CPL3 `UD2` site with the specified register state; arbitrary crashes do not pass.

The same final **3829-byte ELF** also executes on Linux 6.18.64. It checks vector
ordering, both directions of positive-prefix progress, aliased destinations,
descriptors overwritten during scatter, shared and independent cursors, append,
empty vectors and EOF. Invalid segments use `0x700000`, outside both ELF load
segments; `0x601000` is a mapped stack page and is not used as an invalid segment.
The final file contents are compared exactly.

The integrated repository also repeats this complete six-run campaign through
the [actual main Make entry](../validation/native-vfs-iovec-main-20261209/README.md).
All 249 transitive frozen inputs match current bytes. Its separate 2323-file
archive retains the complete isolated workspace, base objects and runtime
observations. The original work-branch and main Make campaigns each have six
runs; no source review is counted as another execution.

## Existing guest regressions with the vector bundle

The [retained eight-group regression](../validation/native-vfs-existing-common-iovec-20261209/README.md)
executes all original case matrices against the new common bundle:

| Existing group | PC/Q35 runs | Production passes | Incorrect implementations detected | Refusals observed |
| --- | ---: | ---: | ---: | ---: |
| Unified router | 8 | 2 | 4 | 2 |
| Close range | 4 | 2 | 2 | 0 |
| Legacy open | 2 | 2 | 0 | 0 |
| Descriptor query | 4 | 2 | 2 | 0 |
| Unified replacement | 10 | 2 | 6 | 2 |
| Dense seek | 4 | 2 | 2 | 0 |
| Status flags | 10 | 2 | 6 | 2 |
| Write user | 6 | 2 | 4 | 0 |
| **Total** | **48** | **16** | **26** | **6** |

The final matrix uses the second legacy-open run, whose parent and worker both
freeze the Make recipe. Its earlier two executions remain archived but are
excluded from these 48 runs. Across the final eight campaigns, 260 unique frozen
inputs agree and exactly match the integrated files. Nine archives retain
18222 original files including the historical legacy attempt. All archive
members were independently read back and rehashed during main integration.
The new vector guest is counted separately. Ordinary production guest bundles
have 20 objects; the existing write-user helper requires 21.

## Reproduction and remaining scope

Use absolute compiler/QEMU paths and fresh output directories:

```sh
make test-linux-vfs-dispatch test-linux-vfs-iovec-dispatch \
  HEPTA_COMPILER=/path/to/core/native-compiler \
  HEPTA_LINK_VIEWS_COMPILER_DIR=/path/to/link-views-compiler \
  HEPTA_LINK_SUBVIEWS_COMPILER_DIR=/path/to/link-subviews-compiler \
  HEPTA_LINK_DISJOINT_COMPILER_DIR=/path/to/link-disjoint-compiler

make test-guest-native-vfs-iovec \
  HEPTA_COMPILER=/path/to/core/native-compiler \
  HEPTA_KERNEL_COMPILER_DIR=/path/to/kernel-compiler \
  HEPTA_SYSCALL_CAPTURE_COMPILER_DIR=/path/to/syscall-capture-compiler \
  HEPTA_LINK_VIEWS_COMPILER_DIR=/path/to/link-views-compiler \
  HEPTA_LINK_SUBVIEWS_COMPILER_DIR=/path/to/link-subviews-compiler \
  HEPTA_LINK_DISJOINT_COMPILER_DIR=/path/to/link-disjoint-compiler \
  QEMU=/absolute/path/to/qemu-system-x86_64
```

The sixteen routed numbers are `0,1,2,3,8,17,18,19,20,32,33,72,77,257,292,436`.
The profile still has eight descriptors/OFDs, two RAM inodes, 4096-byte files,
exclusive canonical ownership and one stable mapped user window. General
faultable user copying, concurrent unmap, arbitrary descriptor and file capacity,
other file types, positional vector calls, x32 and the remaining full Linux
semantics are open. Earlier pinned-Linux vector evidence retains its own exact
scope; these new reports do not relabel local Linux execution as pinned-baseline
execution or remote CI success.
