# Native HIA static disjoint sibling views

The separately locked `hepta.hia.program.disjoint.v1` profile permits simultaneous
borrowed views of proven disjoint byte intervals within one parent buffer. It
addresses compositions such as a 33,264-byte vector-I/O arena containing request,
reply, transaction, staging and preview regions while calling unchanged native
three-buffer providers.

```text
hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf
```

The operations remain `borrow.read_range`, `borrow.mut_range` and `loan.end`.
The public descriptor representation, HIALVW01 metadata, synchronous call
contract and existing 16/24-object prelink gates are unchanged. Every mutable
argument must denote storage disjoint from every other live argument. External
parameters retain that caller precondition; this compiler does not add a runtime
alias detector for arbitrary externally supplied descriptors.

## Exact admission rule

Only direct `usize` literal `const` definitions establish static offset and length
facts. Each candidate interval is checked before computing its end: its length
must be at most `UINT64_MAX - offset`. A pair of derived views may share a root
when they have the same immediate parent, both intervals are known, and their
half-open byte sets are disjoint. Adjacent intervals and empty intervals qualify.
Arithmetic results, casts, function parameters and other unknown values do not
establish the extra proof. Existing read/read sharing remains permitted.

The compiler keeps the original root, origin and parent link for every derived
view. It does not invent allocation roots. Existing live-child checks continue
to reject parent **data access** until every child ends, including after only
one sibling has ended. Existing `buffer.len` metadata observation is unchanged.
Ending a parent with a live child, ending a loan twice, using an ended child and
returning with an unclosed child remain errors.

The new profile deliberately keeps derived loans inside one block and refuses
returned derived views. Parent/root parameters can traverse the existing CFG
rules after their children end. A helper receiving genuinely disjoint external
arguments may create a dynamic nested subview locally under the existing checks;
unknown dynamic ranges cannot justify simultaneous same-parent mutable siblings.

All generated subviews retain the existing runtime range guards: offset must
fit the parent extent, size must fit the remainder, and pointer addition must not
wrap, even for an empty view. Static disjointness is not a substitute for those
checks.

## Native bootstrap and storage

`tools/hia_link_disjoint_overlay.py` authors ordinary HIA compiler source. The
already pinned kernel compiler emits the first executable; it then performs
three native self-rebuilds under an empty PATH. All four executables must match
the separate lock exactly. No executable bytes are authored or patched by
Python, and no target assembly is introduced.

The candidate stays within the existing 192-function, 2,048-block,
10,000-instruction compiler limits. Its two new proof helpers bring the authored
source to 139 functions, 1,839 blocks and 9,887 instructions. Existing compiler
profiles and capacity limits remain intact. The new 2,048-entry proof table uses
49,152 bytes at private workspace offsets `[1336848,1386000)` and is cleared for
every function on every pass. The full compiler workspace remains 2 MiB.

The old subview compiler is preserved under its original lock. Qualification
recompiles its own compiler source and existing old-profile accepted/refused
programs through both compilers, requiring identical outputs and decisions.

## Qualification

The host campaign executes guarded native sibling calls, compares every
accessible payload/canary byte, and calls the unchanged scalar VFS provider with
three genuine subregions of one arena against its independent model. It checks
native invalid-range traps, empty-sibling pointer overflow, dirty and repeatedly
reused compiler workspaces, literal facts in one function followed by unknown
values at the same SSA indices in a later function, and an old header following
a new header in the same workspace.

Negative compiler variants are compiled by the locked native producer from
changed HIA compiler source. They probe overlap admission, fabricated nonliteral
facts, unchecked constant overflow, forged fresh roots, omitted parent-loan
checks, stale proof slots, wrong native subview pointers and omitted range guards.
Unsafe alias objects are inspected for erroneous admission and are not executed.
The pointer/range lowering controls execute only within isolated guarded host
processes and must be detected by the native results or complete memory images.

After the parent Makefile includes `tools/hia_link_disjoint.mk`, reproduction is:

```sh
make bootstrap-hia-link-disjoint \
  HEPTA_LINK_DISJOINT_UPSTREAM_ROOT=.toolchain/hepta \
  HEPTA_KERNEL_COMPILER_DIR=.toolchain/kernel-compiler

make test-native-hia-link-disjoint \
  HEPTA_LINK_DISJOINT_UPSTREAM_ROOT=.toolchain/hepta \
  HEPTA_COMPILER=.toolchain/compiler/native-compiler \
  HEPTA_LINK_SUBVIEWS_COMPILER_DIR=.toolchain/link-subviews-compiler \
  HEPTA_LINK_VIEWS_COMPILER_DIR=.toolchain/link-views-compiler \
  HEPTA_KERNEL_COMPILER_DIR=.toolchain/kernel-compiler
```

The campaign can additionally retain and compile a specific composition with
`--composition-source`; execution and Linux comparisons for that composition
remain separate evidence. This bounded compiler extension is not a general
ownership proof, a complete compiler-correctness proof, or full Linux acceptance.
