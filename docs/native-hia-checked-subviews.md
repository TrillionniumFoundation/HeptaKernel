# Checked native HIA subviews

The separate `hepta.hia.program.subviews.v1` profile adds checked read-only and
mutable subviews to the existing synchronous borrowed-view object ABI. The
original Core, scalar-link, borrowed-view and kernel compiler locks remain
unchanged. Existing profile headers refuse the new operations.

Native HIA can now pass request128 from call224, or state8992 from state9024,
to an unchanged imported owner. This compiler qualification has no guest
executions of its own. Subsequent adoption is recorded by the
[unified host router](native-linux-vfs-replacement.md),
[original unified guest](native-vfs-unified-router.md) and
[replacement guest](native-vfs-unified-replace.md), each with its own frozen
inputs and observations. Full Linux acceptance remains **HOLD**.

## Operations and capabilities

```text
part:readbuf = borrow.read_range(source,offset,size)
part:mutbuf = borrow.mut_range(source,offset,size)
```

Both operations require exactly three operands, `usize` offset and size, and
the `trap` effect. Mutable ranges require a mutable or owned source; read-only
sources cannot be promoted. The borrowed-link profile still refuses allocation
effects and owned public parameters/results.

The emitted code checks `offset <= parent.length`, then
`size <= parent.length - offset`, then that `parent.pointer + offset` does not
wrap. A failure executes `UD2` before deriving a usable view or accessing its
bytes. Subtraction avoids overflowing `offset + size`. Success produces exactly
`(parent.pointer + offset, size)`. Empty ranges are checked too: offset equal
to length is admitted with size zero, and pointer arithmetic must not wrap.

The child retains the source root, origin and parent identity. The original
loan-borrow, access, call, finish, CFG transfer and join rules are unchanged.
Parents remain suspended while their child is live; children must be ended
with `loan.end`. Same-root siblings with a mutable participant remain refused
even for disjoint numerical ranges. There is no fresh-root substitution or
split-borrow exception. Nested and CFG-carried subviews are executed in tests.

The public ABI retains at most six register words, with pointer and length
occupying two words per view. External mutable arguments must be genuinely
disjoint, accessible regions. Subviews neither allocate storage nor validate
arbitrary externally supplied pointers. Explicit wrapping-pointer tests use
deliberately invalid numeric descriptors to observe arithmetic rejection.

## Reproducible compiler

`tools/hia_link_subviews_overlay.py` extends the retained borrowed-view author
in a separate file. Python authors ordinary HIA compiler source; the locked
native producer emits all new compiler and subject machine code.

The upstream authoring commit is
`f33d8da316de8fdf27b504371f1a5310997ff548`. The new lock pins its clean Git
identity, selfhost source, complete 1150-file Python manifest digest, previous
borrowed-view lock, seed/self source and executable bytes. Bootstrap starts
with the existing kernel-profile native compiler and obtains four byte
identical native generations, with `PATH=''`. Seed and successor sources
differ only in their explicit header. The successor compiler profile is
`hepta.hia.subview-compiler.v1`; both new names fit the old 32-byte keyword bound.

| Measure | Candidate | Unchanged bound |
|---|---:|---:|
| Functions | 137 | 192 |
| Blocks | 1797 | 2048 |
| Instructions | 9665 | 10000 |
| Core-form source bytes | 565789 | 1048576 |
| Private workspace bytes | 2097152 | 2097152 |

The 835071-byte native executable has SHA256
`dd609e758f62423ca3484b534f10776fd358c9c5c24ef25a1b05ea145717fd4e`.
Ordinary payload limits remain 128 functions, 1536 blocks and 8192 instructions.

## Qualification and controls

`tests/test_hia_link_subviews.py` runs actual native objects. Providers use the
previous locked borrowed-view compiler; subview callers use the new compiler.
The native prelink gate and `ld` consume one identical set of sealed memfd
bytes, bound to original compiler receipt hashes. Original files are reread,
and complete linked/loaded text is compared with only declared rel32 changes.

- 224 dynamic read/mut, nested, CFG and distinct-root copy calls compare every
  accessible byte, including canaries, with exact start/end `PROT_NONE` guards.
- Read and mutable calls each cover 13 inaccessible-page/overflow cases:
  four valid empty returns in total and 22 expected `SIGILL` outcomes.
  `SIGSEGV` is never accepted as range rejection.
- 28 compile refusals cover arity/type/effect errors, read-to-mut promotion,
  ended/unclosed loans, suspended parents, duplicate mutable arguments,
  same-root siblings, dropped CFG parents, root joins and previous headers.
- 46 old-profile output/refusal comparisons are byte exact, including the
  previous borrowed-view compiler rebuilding its own executable and unchanged
  Core capacity boundaries.
- 18 calls import unchanged scalar and I/O owners. Scalar uses real separate
  call224, reply96 and state9024 roots; HIA selects request128/state8992,
  preserves both tails and observes full 64-bit results. I/O selects request128
  from call224 and executes read/write/pread64/pwrite64 through the original
  three objects with complete user/state comparisons.

Four compiler-source controls are built by the locked native producer. Exact
source diffs, executables and objects are retained:

| Control | Observed detection |
|---|---|
| Wrong derived pointer | Normal native return; complete destination mismatch |
| Wrong derived length | Normal native return; wrong result and destination |
| Omit range guards | Invalid empty range returns instead of `SIGILL` |
| Replace child root | Same-root read/mut sibling source wrongly compiles; unsafe alias object is not executed |

These are concrete sensitivity checks, not a formal compiler/ownership proof.

## Reproduction and evidence

```sh
make bootstrap-hia-link-subviews \
  HEPTA_LINK_SUBVIEWS_UPSTREAM_ROOT=/path/to/hepta-f33d8da \
  HEPTA_LINK_SUBVIEWS_COMPILER_DIR=/new/subviews-compiler \
  HEPTA_KERNEL_COMPILER_DIR=/qualified/kernel-compiler

make test-native-hia-link-subviews \
  HEPTA_COMPILER=/qualified/core/native-compiler \
  HEPTA_LINK_SUBVIEWS_UPSTREAM_ROOT=/path/to/hepta-f33d8da \
  HEPTA_LINK_SUBVIEWS_COMPILER_DIR=/new/subviews-compiler \
  HEPTA_LINK_VIEWS_COMPILER_DIR=/qualified/views-compiler \
  HEPTA_KERNEL_COMPILER_DIR=/qualified/kernel-compiler \
  NATIVE_HIA_LINK_SUBVIEWS_OUTPUT=/new/subviews-qualification
```

Runs require fresh output directories and retain failures. The independent CI
workflow uses sparse pinned checkouts plus their explicit bootstrap support
manifests, avoiding a full Hepta worktree. The local receipt and complete
indexed archive are in `validation/native-hia-checked-subviews-20261208/`.
No remote CI success is claimed.

Subviews do not create reply storage. A future three-root dispatcher may
reserve an actual dedicated reply96 tail in a larger arena, or use a separate
reply root. Passing request128 and mutable reply96 from the same root remains
invalid. This batch qualifies checked views and native shape adaptation;
unified dispatch, actual CPL3 execution and wider Linux behavior require
separate evidence.
