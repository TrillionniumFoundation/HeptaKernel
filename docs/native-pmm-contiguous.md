# Native HIA contiguous physical-page runs

`src/pmm_contiguous.hepta` extends the existing single-arena PMM bitmap format
with allocation and release of contiguous physical-page runs. It chooses the
lowest available physical address that satisfies the requested power-of-two
page alignment. Alignment is applied to the physical page number, including
the arena base; an aligned bitmap index alone is insufficient.

The module uses the existing locked `hepta.hia.program.v8` compiler. Its ordinary
SysV export receives three pointer/length pairs and returns a `u32` status. The
[ABI contract](../compatibility/pmm-contiguous-abi.json) defines every field,
failure code and caller obligation. It is a serialized allocator component;
the default boot image has a separate integration and qualification obligation.

## Request and result

The 32-byte request contains four little-endian `u64` words:

| Operation | First argument | Second argument | Fourth word |
| --- | --- | --- | --- |
| 0: claim | Page count from 1 through 65,536 | Power-of-two alignment in pages from 1 through 2^40 | Zero |
| 1: release | Physical base address of the run | Page count from 1 through 65,536 | Zero |

The 24-byte reply contains full-width status, physical address and page count.
Success returns `[0, address, count]`; an admitted reply buffer receives
`[status, UINT64_MAX, 0]` on failure. A reply of any other length returns status
1 without touching any buffer. The return value and full-width reply status
agree. Unknown operations precede argument checking; complete state validation
precedes range selection or release admission.

The state retains the existing 64-byte PMM header and its bitmap. A set bit
denotes an allocated page. The module validates the magic, page count, physical
extent, reserved prefix, zero header padding, unused tail bits and exact free
count on every call. All reserved pages must remain allocated. Trailing state
bytes are accepted and preserved.

## Mutation and ownership

Allocation first validates the complete state, then scans for a complete
aligned free run. Release first validates the complete state and every page
of the proposed run. Both operations commit bitmap and free-count changes
only after those checks succeed. A failed allocation or release preserves
every PMM byte; it cannot reserve or free a partial prefix of the request.

The caller must hold exclusive access to the state for the entire call. The
multi-byte commit is not a lock-free transaction, and concurrent unprotected
readers or writers are outside the contract. The caller also supplies valid,
pairwise-disjoint request/reply/state ranges and authenticates the arena's
physical ownership. Allocation metadata cannot establish that authority.

Release verifies the bitmap and reserved prefix, while the caller remains
responsible for allocation ownership and for removing mappings and references
to the released pages. The bitmap does not retain original allocation sizes,
so releasing a fully allocated subrange is permitted. Page contents are not
accessed; the caller scrubs or initializes pages before exposing them.

The arena has at most 65,536 pages, uses 4 KiB pages and ends at or below 2^52.
Validation and allocation take linear time in arena size. The component uses
constant auxiliary storage; it neither recurses nor allocates a search table.

## Native execution qualification

Run the host campaign with the locked compiler:

```sh
python3 tests/test_pmm_contiguous.py \
  --compiler .toolchain/compiler/native-compiler-rebuilt-2 \
  --output build/pmm-contiguous-host
```

`tools/pmm_contiguous.mk` provides `test-pmm-contiguous` and a separately linked
`build/pmm-contiguous.o` for guest integration. The host campaign compiles the
exact HIA source twice with an empty environment except `PATH`, requires
identical closed ELF objects, links them and executes the exported machine
code in a child process.

The independent oracle represents the bitmap as a list and selects complete
ranges by whole-list predicates. Tests enumerate small allocation maps and
legal reserved prefixes; exercise fragmented and large arenas, physical
alignment, malformed inputs, full-range boundary cases, stateful reuse and
double release; and compare every request/reply/state byte plus six guard
regions. Three independently compiled changes must be detected: inverted bit
publication, released reserved pages, and index-relative alignment.

A compressed per-call trace retains all before/after roots and guard results.
A saved readback recomputes each oracle result without invoking native code.
Its replay count is kept separate from actual native execution. Booting this
component, installing it into the default runtime, concurrency and complete
Linux memory-management acceptance retain their own evidence requirements.

The [retained host qualification](../validation/native-pmm-contiguous-20261222/README.md)
passes 30,418 actual machine-code calls with 5,095 successful allocations or
releases. It compares 3,943,319 root bytes and 5,840,256 guard bytes. All eight
statuses are observed and all three compiled error controls are detected.
The 23,672-byte object is identical across the two subject compilations.
The archive retains each original call's complete roots and actual guard
bytes, executable artifacts and the matching compiler identity.
