# Native HIA positional vectored I/O

`native_vfs_preadv_syscalls` implements native x86-64 `preadv` and `pwritev`
as an HIA composition of the unchanged canonical owner, vector planner,
positional RAM provider and execution-pin admission. The canonical positional
commit preserves every FD/OFD byte throughout the operation. There is no
temporary assignment to the shared cursor.

This is the existing exclusive graph of eight FDs, eight OFDs and two dense
RAM inodes, with a single stable 4096-byte user snapshot at `0x600000` and
4096-byte file capacity. Full Linux acceptance remains **HOLD**. This
standalone qualification grants no common-router or guest-execution credit.

## Native ABI and fixed Linux source

The [retained source identity](../tests/linux_reference/preadv_locked/identity.json)
records five exact Linux originals from the repository's existing Linux
7.3.4 lock, commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`.
Each entry identifies its original path, retrieval URL, byte count and SHA-256.
The old Linux lock is unchanged.

The syscall table selects native x86-64 numbers **295** and **296**, separately
from the x32 entries. The entry assembly specifies RDI, RSI, RDX, R10 and R8 as
arguments zero through four. `fs/read_write.c` defines `pos_from_hilo` using
two shifts of half the native `long` width. On native x86-64 the fifth
argument contributes no offset bits: the full 64-bit R10 value supplies the
signed position, and R8 is ignored. This implementation neither truncates R10
to 32 bits nor folds R8 into its high half. These are conclusions from the
fixed source and are independently exercised through actual `syscall`
instructions in the Linux-only reference transport.

The public HIA function is:

```text
native_vfs_preadv_syscalls(request:readbuf, arena:mutbuf, state:mutbuf) -> u32
```

| Root or saved field | Exact shape or offset | Meaning |
| --- | ---: | --- |
| Request | 224 bytes | Read-only saved syscall frame plus existing namespace |
| Arena | 33272 bytes | Owned user snapshot, ordinary reply and private transaction storage |
| State | 9024 bytes | Canonical graph8992 plus read-only execution pin32 |
| RAX | 0 | Normalized native syscall295 or296 |
| RDI | 24 | FD; the existing admission applies low32 narrowing |
| RSI | 32 | Address of the vector table |
| RDX | 40 | Vector count; the planner applies low32 narrowing |
| R8 | 48 | `pos_h`, deliberately ignored for this native ABI |
| R10 | 64 | Complete signed64 explicit offset |

The function returns a signed32 count or negative error encoded as `u32`.
The three external roots must be disjoint. Unknown syscall numbers return
`-ENOSYS`; incorrect root sizes return `-EIO` before accessing their contents.
The request, existing reply and execution-pin bytes remain unchanged.

The fixed `do_preadv` and `do_pwritev` functions reject a negative position
before looking up the FD. For ordinary seekable RAM files, the remaining
order is FD/access admission, vector count and complete import/range checking,
then nonempty logical-total position overflow checking, then data transfer.
An empty imported total returns without position-plus-total work or data
access. The planner preserves the existing single-vector range exception,
table-before-data ordering and positive-prefix behavior.

`O_APPEND` causes positional writes to target the current inode end in this
Linux profile while leaving the shared OFD cursor unchanged. The supplied
offset must still be nonnegative, and its sum with the full imported logical
total must fit before the append location is selected for transfer. A
positive prefix does not excuse an earlier logical-total overflow.

The fixed source also contains `-ESPIPE` for descriptors lacking positional
support. This graph represents seekable RAM files only; the increment does
not add pipe, device or other file-type state. The `preadv2`/`pwritev2`
offset-minus-one and flags semantics, x32 and compat ABI are excluded.

## Transaction storage and the verifier bridge

| Arena range | Size | Purpose |
| --- | ---: | --- |
| [0,4096) | 4096 | Actual owned user snapshot |
| [4096,4192) | 96 | Existing ordinary reply, unchanged |
| [4192,12584) | 8392 | Original owner transaction |
| [4192,4240) | 48 | Owner request, positional operation5 or6 |
| [4240,8456) | 4216 | Owner preparation and private RAM work |
| [4336,8456) | 4120 | Original positional RAM work |
| [8456,12584) | 4128 | **Actual original positional RAM reply** |
| [12584,20840) | 8256 | Immutable imported-vector plan and gathered data |
| [20840,25048) | 4208 | Private iovec phase header and copied reply |
| [25048,29176) | 4128 | Positional RAM request32 plus payload4096 |
| [25080,29176) | 4096 | Private flat owner input/output |
| [29176,33272) | 4096 | Private read scatter preview |

Nested rows describe storage reuse. All simultaneously borrowed siblings are
literal disjoint spans admitted by the separately locked
`hepta.hia.program.disjoint.v1` profile. The old compiler profiles and locks
are unchanged.

After rejecting a negative explicit position, the adapter constructs the same
private zero-count sequential admission used by native `readv`/`writev`.
This validates FD/access, the exclusive canonical graph and execution pin
without moving a cursor or generation. The owner next prepares true positional
operation5 or6 with count zero and the actual explicit offset. The planner
imports descriptors using the explicit offset and the owner's effective
position. A nonempty selected prefix is prepared again with its exact count.

The original positional RAM provider receives operation7 or8, the inode
generation, selected count and effective offset. Its private work keeps the
old bounded OFD cursor. Reads do not increment any canonical generation;
positive writes increment only the written inode generation.

The unchanged iovec phase-one verifier expects a sequential receipt's
position and generation. The adapter therefore makes a separate private
copy of the original RAM reply, preserving status, amount and payload. In
that copy only, it supplies `effective_position + amount` and a private
validation epoch of one; the corresponding phase header uses epoch zero.
This is an internal ABI translation for vector-plan/scatter validation.
Neither translated field represents canonical metadata.

The **actual** reply at `[8456,12584)` is never normalized. It remains inside
the original owner transaction. The final `open_owner` positional commit
checks its status, amount, original bounded position and actual inode epoch,
the complete FD/OFD/inode identities, explicit effective offset and every RAM
work byte. For reads it also validates every meaningful reply payload byte
against the canonical inode. It publishes only after these checks. Only a
matching successful count permits the adapter to publish the private read
preview to the user snapshot.

The positional RAM provider defines four reply words. A successful read also
defines its returned payload prefix. For a write, bytes `[32,4128)` of that
reply are untouched private scratch; the owner checks write data through the
full RAM work and flat request instead. Those unused reply-tail bytes have
no semantic requirement. The qualification includes a permitted write-tail
perturbation and verifies that only two private scratch bytes differ while
the entire user page, canonical state, FD/OFD metadata and written inode
remain equal to the independent model. It does not claim a rejection for
undefined tail bytes.

Every positive positional call preserves all first768 canonical bytes.
`preadv` preserves all9024 state bytes. `pwritev` publishes only the selected
inode's content, size and generation. Empty operations, failed imports and
rejected defined receipt fields leave actual user and canonical state
unchanged. Private scratch after4192 can change on either success or failure.

## Build and source identity

The [builder](../tools/build_hia_vfs_preadv.py) exports `source_paths`,
`build_objects` and `build_bundle`, using the same compiler arguments as the
native sequential vector builder. `build_objects` returns four objects:

1. The new native positional vector adapter.
2. The unchanged `open_owner` body.
3. The unchanged `iovec_io` body.
4. The unchanged `vfs_ram_file_pwrite.hepta` body, exported through a native
   `ram_file_positional` wrapper to avoid collision with sequential RAM.

The complete original body of each provider is preserved and separately
hashed. The RAM wrapper calls its original `ram_file` function; it does not
reimplement any RAM operation. Standalone qualification adds the unchanged
`vfs_exec_io_syscalls` admission as a fifth object. A common bundle that
already contains owner, vector planner and admission needs only the new
adapter and positional RAM object.

Each object is compiled twice with empty `PATH`, compared byte for byte,
admitted by the original native prelink gate and linked from sealed identical
objects. Complete linked and loaded text is checked with only declared
relocations. The target call sequence and emitted target machine code come
from HIA; Python and C provide qualification and reference transport.

## Qualification method

The [standalone driver](../tests/test_x86_vfs_preadv_syscalls.py) compares every
byte of request224, arena33272 and state9024 with separately Core-compiled
original providers orchestrated in Python. This scratch oracle independently
checks HIA control flow and span placement; it reuses the original provider
algorithms. A separate pure Python object/vector/positional model checks all
user-visible bytes, return values and the entire canonical graph. The two
oracles have distinct roles and are not described as wholly independent
implementations of every provider algorithm.

Directed and randomized cases cover distinct explicit and OFD positions,
shared aliases, separate opens of one inode, the second inode, dirty reused
workspace, sparse gap zeroing within the dense capacity, table/data overlap,
positive prefixes, append behavior, signed offsets, full logical totals,
FD/count narrowing, pin consistency and exhausted inode/OFD generations.

Protected child processes use real inaccessible neighboring pages and
read-only requests. Successful reads run with the full canonical state
read-only. Successful positional writes run with the FD/OFD region ending
exactly at a page boundary and its complete page read-only. This detects even
a temporary cursor or epoch store. Pointer-avoiding refusals run with actual
user or entire arena/state roots inaccessible.

The [Linux-only C transport](../tests/linux_reference/native_preadv_oracle.c)
is a PIE executable and reserves a fresh stable page at `0x600000` with
inaccessible neighboring pages. Subject operations use an explicit raw
`syscall` instruction with R10 and R8, not a libc positional wrapper. It
compares return values, complete file contents, all4096 user bytes, the
original FD cursor and a duplicate descriptor's shared cursor. Only a valid
logical FD is translated to its private host number. Actual Linux execution
uses the recorded host kernel; retained7.3.4 source identity does not confer
pinned-kernel execution credit.

Compiled controls alter offset-register selection, offset width, R8 handling,
negative-offset precedence, admission, gather, vector verification, final
owner validation and user publication. Separate source controls corrupt each
defined real reply word, real read payload, RAM work, plan padding or the
private verifier's translated position/epoch. Their defined-field refusals
run with actual canonical and user pages read-only. A final paired control
removes owner validation after damaging the actual position: the harness
detects the resulting illicit read publication. This demonstrates why the
private verifier conversion cannot substitute for the final owner gate.

## Reproduction and limits

The final standalone campaign passed **711** complete native/model calls:
174 directed, 350 deterministic randomized, 72 execution-pin, 103 malformed
root/graph cases and 12 operations reusing the same dirty arena and live
shared graph. It also passed 17 protected-process probes, 134 actual Linux
raw syscall comparisons, nine compiled wrong-implementation controls, nine
receipt/plan damage variants and the compound omitted-owner-validation
control. The receipt variants include 17 actual read-only publication-page
refusals and one permitted undefined write-tail perturbation.

All66 frozen inputs were reread unchanged. The production adapter SHA-256 is
`f6c89ca6c97c218635421f793c92c9c232dea4a99123b1053b30c56799902fe8`;
its twice-identical native object is
`efdab3f655de550abed8aedda468d21f2c45bc38edb10b5f8ff12e752b1cbf6f`.
The complete final report SHA-256 is
`fb36f52345ef3fcce5544a0b2d523cc58bc8074dcb831c998b35051bbbf44203`.
The actual Linux reference kernel was6.18.64. No pinned Linux boot,
common-router dispatch or PC/Q35 guest execution is credited here.

The archive retains all4050 original files from the final campaign, the
earlier failed tail assertion, the initial draft compile refusal and the
three qualified compiler executables. Each member was reopened and rehashed.
The archive SHA-256 is
`59a68adbc4109f7700b6c342ca4309d741c2483738069e8873d2b4b5c7c36904`.

After independently qualifying the three locked compilers:

```sh
make -f Makefile -f tools/vfs_native_preadv.mk test-native-vfs-preadv \
  HEPTA_COMPILER=/absolute/path/to/native-compiler \
  HEPTA_LINK_VIEWS_COMPILER_DIR=/absolute/path/to/link-views-compiler \
  HEPTA_LINK_DISJOINT_COMPILER_DIR=/absolute/path/to/link-disjoint-compiler \
  NATIVE_VFS_PREADV_OUTPUT=/absolute/path/to/new-output
```

The [retained campaign](../validation/native-vfs-preadv-composition-20261209/README.md)
provides the concrete result, source bindings, raw observations and compiled
controls. General process-owned FD tables, concurrent publication, arbitrary
user mappings, faultable CPL0 copying, other file types, large or sparse
backing stores and positional-v2 flags remain outside this increment.
