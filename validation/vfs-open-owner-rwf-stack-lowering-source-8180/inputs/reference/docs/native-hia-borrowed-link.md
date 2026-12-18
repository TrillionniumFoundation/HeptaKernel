# Native HIA borrowed-view object linking

The separate `hepta.hia.program.link-views.v1` compiler profile admits native
HIA calls between independently compiled objects with `readbuf` and `mutbuf`
parameters. Three views occupy the six x86-64 SysV integer argument registers.
The caller and provider wrappers transport the actual pointer and length words;
the provider executes its own native HIA loads, copies and fills. No host callback
implements the imported function. Scalar parameters and scalar/unit results
remain available in the same interface.

This is an ordinary user-space linking qualification. It supplies a prerequisite
for linking existing three-view VFS owners; it does not itself deliver a combined
VFS kernel, arbitrary memory ownership, guest execution or full Linux acceptance.
The full acceptance result remains **HOLD**. Existing Core, privileged and scalar
compiler locks are unchanged.

## Borrow and call contract

Use a mandatory export list followed by imports and function definitions:

```text
hia-asm.v1 hepta.hia.program.link-views.v1 selfhost_elf
exports(view_caller)
import view_provider(readbuf,mutbuf,mutbuf) -> (u32) effects(read,write,trap)
fn view_caller(source:readbuf,target:mutbuf,state:mutbuf) -> (u32) effects(read,write,trap) entry(start)
block start(source:readbuf,target:mutbuf,state:mutbuf)
  result:u32 = call(source,target,state) {"function":"view_provider"}
  ret(result)
end
```

The provider declares `exports(view_provider)` and defines precisely the imported
ordered parameter types, result and effect set. Its internal functions remain
code within the local text section, without individual public ELF symbols.
Explicitly named public wrappers are global, so independently compiled providers
can reuse their internal function names while public export names must remain
unique.

There are zero through six source parameters, consuming at most six register
words in total. Each scalar consumes one word; each view consumes two consecutive
words, pointer first and length second. Arguments use `RDI`, `RSI`, `RDX`, `RCX`,
`R8` and `R9`. A four-view signature or any seven-word mixed signature is refused.
No stack-passed public arguments are silently omitted. Zero or one scalar/unit
result is permitted; `RAX` is normalized to its declared scalar type. No borrowed
or owned result may cross this boundary.

Every call is synchronous. Shared reads may alias. Each mutable view must be
disjoint from all other live arguments, including read views. A provider cannot
retain or return an input view. The ordinary HIA type, effect, loan-access and
tracked-root rules apply before an imported call: the same mutable identity
cannot appear twice, a mutable parent cannot be accessed while its child loan is
live, an ended loan cannot be used, and reborrows must be ended. Repeated
read-only identities are admitted. After a valid call, the borrowed arguments
remain available to the caller; they are not consumed owners.

**The external transport must supply valid, accessible, properly separated
regions and an executing stack.** Public wrappers do not dynamically compare
unrelated numerical addresses. Two external arguments can be distinct source
roots while their runtime ranges overlap; passing such an overlap violates the
interface premise. Compiler tracked-root refusal is not proof that arbitrary
externally supplied pointers are disjoint. The scalar types do not authorize
dereferencing integers as pointers.

Allocation effects, owned `buffer`/`chain` imports, returned views and C runtime
or loader-hook imports are refused. Import/export names, exact ordered types,
result and effects must match across objects. Cross-object dependency cycles are
rejected conservatively at the object level, preserving the existing acyclic
call premise. The profile allows up to 64 imports and 128 exports per object.

## Native compiler and reproducible boundary

The compiler author is
[`tools/hia_link_views_overlay.py`](../tools/hia_link_views_overlay.py). It extends
the separately qualified scalar source author and produces textual HIA from
the unchanged upstream authoring checkout
`f33d8da316de8fdf27b504371f1a5310997ff548`. The source author does not emit or patch
subject ELF machine code. The already locked native kernel compiler consumes
the ordinary Core seed header, then native successors consume the new closed
compiler-source profile. The same compiler body is used at every generation.

| Artifact | SHA-256 |
| --- | --- |
| Existing Core compiler | `87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54` |
| Existing native producer | `b19fe9a9388a8f1fee38dda4549a7728ec88265d6cc51a571737afeb7e190a78` |
| Borrowed-view seed HIA | `23cc3584d7a5b56f02bb512e22d9d5b6782881b7256749e227a4cc42bdd44519` |
| Borrowed-view successor HIA | `10e7bc6d9161741693042eb51a287a14b193930222e504554bc30eba85e4c05e` |
| All four native compiler executables | `58c29b2e61579f436b1231e89a1eb81b5cfa1fcf6036938f7fdb74e37781a3c4` |
| Native prelink HIA | `7e12a3e15d5b51e30d8d6a61f6e65dd1429739ff5237a06422ba6919aa6619b5` |

The executable is 810,457 bytes. The lock records the complete identities in
[`compatibility/hia-link-views-toolchain-lock.json`](../compatibility/hia-link-views-toolchain-lock.json).
Bootstrap runs the producer and three successors with an empty `PATH`, requires
their entire executable bytes to match and rereads sources and tools before
declaring success. The private compiler-source profile has limits 192 functions,
2048 blocks, 10000 instructions and a 2 MiB workspace; ordinary Core and both
public linking profiles retain their 128/1536/8192 limits. A larger private
compiler implementation does not relax ordinary payload limits.

## Native prelink gate

[`src/hia_view_prelink.hepta`](../src/hia_view_prelink.hepta) is independently
compiled with the original Core compiler. It consumes actual ELF bytes via the
existing `(readbuf,mutbuf,mutbuf) -> u32` host entry. The input envelope is
`HIALVS01`, a u64 object count, contiguous `(offset,size)` u64 pairs, and complete
object bytes. It accepts 1 through 16 objects, each at most 1 MiB, no more than
1024 interface records overall, and at most 16 MiB total envelope bytes. Output
is exactly 256 bytes and workspace exactly 65536 bytes. On refusal the output
is unchanged; scratch may change. On success the output starts with `HIALVO01`,
then object, record and relocation counts, and a topological object order.

Objects use the same canonical eight ELF section entries as the scalar profile.
Their `.hia.abi` header is `HIALVW01`, version 1, record count and 320-byte stride.
Records retain the scalar ABI layout, with view tags `6` for `readbuf` and `7`
for `mutbuf`; offset 312 is now contract identifier `1`. That contract identifies
the synchronous no-retention/disjoint-mutable-input rule. The gate verifies the
six-register word budget independently from source parameter count and refuses
old scalar metadata as a view object.

Every import has a real undefined `STT_FUNC` ELF symbol and compiler-owned
`R_X86_64_PLT32` relocation on an `E8` four-byte call operand, addend `-4`. The
gate verifies the exact compact sections, zero padding, symbol/string/metadata
binding, bounds, zero unresolved operands, ordered relocation extents and
compiler-recorded call counts. Import/provider signatures and contracts must
agree, providers must be unique and present, and the object graph must be
acyclic. Return codes retain the scalar gate's meanings:

| Code | Meaning |
| ---: | --- |
| 0 | Accepted bundle |
| 1 | Wrong output/workspace size |
| 2 | Envelope or object-span error |
| 3 | ELF header/identity error |
| 4 | Canonical section layout error |
| 5 | Metadata, register budget, contract or forbidden interface |
| 6 | Symbol/name/record binding error |
| 7 | Relocation, operand or call-count binding error |
| 8 | Import/provider signature or effect mismatch |
| 9 | Duplicate provider |
| 10 | Missing provider |
| 11 | Object dependency cycle |

GNU `ld` performs the final relocations using `--no-undefined`, `-Bsymbolic` and
`-z noexecstack`. The harness compares every original object text byte with its
linked range, allowing only the declared four-byte rel32 operands to change.
It then compares complete mapped code against the final ELF before observing
native calls. Input objects are frozen and reread. No C provider or undefined
runtime dependency participates in the subject calls.

## Independent qualification

`tests/test_hia_link_views.py` checks every sequence of one-word scalars and
two-word views that fills all six register lanes, using distinct weights, scalar
values wider than 32 bits and independently chosen view lengths. Actual
cross-object mutation copies a bounded read prefix into one mutable view and
fills another, with the full accessible mapping observed. Direct, reborrowed,
repeated and three-object calls exercise register preservation across imports.
Separate calls cover shared read identities, void results, and full-width signed
returns.

Read inputs are OS-protected read-only mappings. Mutation cases include complete
prefix/suffix canary checks and independent runs whose logical ends touch real
`PROT_NONE` pages, including empty views. The external host observes pointer and
length transport, all payload bytes and all accessible canary bytes. The host
does not simulate provider mutation or call the provider on the caller's behalf.

Source refusals exercise register capacity, owners and borrowed results,
allocation/effect mismatches, mutable/read alias roots, use of ended loans,
suspended parents, unfinished reborrows and interface namespace restrictions.
Prelink cases cover missing/duplicate providers, ordered type/arity/result/effect
mismatches, profile confusion and dependency cycles.

A separate 29-case raw-input matrix checks actual native parsing of truncated
envelopes and objects, excessive counts, overflowing section/symbol/relocation
offsets, invalid section flags, metadata/unused-word corruption and wrong output
or scratch sizes. Every input, output and scratch logical end touches a real
`PROT_NONE` page. Exact refusal codes, complete input bytes, accessible canaries
and unchanged refused outputs are checked; corrupted ELF objects are never
executed. One valid guarded bundle serves as the positive parser control.

Eight controls are separate HIA compiler sources compiled by the locked native
producer. Five emit wrong ABI contract/type/register-budget or relocation/count
metadata and must be refused by the native gate without changing output bytes.
Two deliberately corrupt caller or export length transport; their structurally
valid objects pass the gate, but actual length results must disagree with the
independent oracle. Their providers only read lengths, so the broken metadata
transport is not used for memory access. The final control bypasses imported
loan checking and must incorrectly accept a suspended mutable parent and a
read/mutable pair from the same root, both of which the real compiler refuses.
Those unsafe subjects are never executed. A duplicated identical mutable SSA
argument is independently refused by the argument parser even with loan-call
checking removed; the retained development run records that earlier control's
failure instead of crediting it as a loan-check mutant detection.

These controls explicitly distinguish structural object admission from code
semantics. The gate is not a proof that arbitrary jointly forged instructions
and metadata obey their declarations. Formal compiler correctness, object
provenance and general ownership proofs remain open.

`tests/test_hia_link_views_legacy.py` compares exact outputs and refusals with
the locked Core and scalar compilers. The Core cases include the original
function/block/instruction boundaries, six existing kernel/VFS modules and
the legacy allocator object. Scalar cases include accepted and rejected
interfaces and actual reconstruction of the unchanged scalar compiler from its
own HIA source. Only final retained PASS reports establish that these checks
completed; development failures remain separate records.

## Reproduction and integration

Prepare the existing Core, kernel and scalar compiler profiles as documented in
[build.md](build.md) and [native-hia-scalar-link.md](native-hia-scalar-link.md).
The authoring root must be clean at the locked Core upstream commit. Bootstrap
and qualification refuse existing output directories.

```sh
make bootstrap-hia-link-views \
  HEPTA_LINK_VIEWS_UPSTREAM_ROOT=/path/to/pinned-hepta-core \
  HEPTA_KERNEL_COMPILER_DIR=/path/to/qualified-kernel-compiler \
  HEPTA_LINK_VIEWS_COMPILER_DIR=/path/to/new-view-compiler

make test-native-hia-link-views \
  HEPTA_LINK_VIEWS_UPSTREAM_ROOT=/path/to/pinned-hepta-core \
  HEPTA_COMPILER=/path/to/qualified-core/native-compiler \
  HEPTA_KERNEL_COMPILER_DIR=/path/to/qualified-kernel-compiler \
  HEPTA_LINK_SCALAR_COMPILER_DIR=/path/to/qualified-scalar-compiler \
  HEPTA_LINK_VIEWS_COMPILER_DIR=/path/to/new-view-compiler \
  NATIVE_HIA_LINK_VIEWS_OUTPUT=build/new-view-link-qualification
```

The dedicated workflow rebuilds all required locked profiles from source and
runs the same Make qualification target. The test freezes and rereads its
Makefile include, workflow and scoped document with the production inputs.
Component qualification does not change any whole-Linux gate or complete
syscall obligation. A real VFS composition must retain its own state contracts,
Linux comparisons, failure precedence, executable pins and hardware evidence;
the borrowed-view ABI alone supplies none of those application invariants.
