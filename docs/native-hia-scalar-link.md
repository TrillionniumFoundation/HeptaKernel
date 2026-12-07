# Native HIA scalar object linking

This slice adds independent HIA scalar imports, compiler-emitted ELF relocations,
and an ordinary native HIA prelink gate. It makes one native HIA object call a
scalar function exported by another native HIA object. The host does not call the
provider on behalf of the caller. The executable call instruction, register
transport, provider wrapper, and return handling are emitted by native HIA.

The scope is ordinary user space, x86-64 ELF, at most six scalar parameters, and
zero or one scalar result. No guest, privileged entry, exception-control fixture,
or new operating-system runtime is involved. Full Linux acceptance remains
**HOLD**. Borrowed views, pointers, and owned values across object boundaries are
not admitted. This does not yet combine the existing three-view VFS owners into
one linked HIA owner.

## Existing ABI and the concrete gap

The pinned Core compiler has two public entry modes. Its default entry accepts
`(readbuf, mutbuf, mutbuf) -> u32`. The existing `exports(...)` mode accepts
scalar signatures, including `u64` results, and emits public scalar wrappers.
That existing scalar export feature does not admit borrowed-view exports. Local
HIA calls use a private argument/result-slot ABI and resolve within the same
source module. The existing allocation profile's closed `calloc`/`free`
relocations are not a general import facility.

These distinctions are visible in the pinned upstream
[`generate_hia_selfhost.py`](https://github.com/TrillionniumFoundation/Hepta/blob/f33d8da316de8fdf27b504371f1a5310997ff548/tools/generate_hia_selfhost.py),
[`hia_selfhost_exports.py`](https://github.com/TrillionniumFoundation/Hepta/blob/f33d8da316de8fdf27b504371f1a5310997ff548/tools/hia_selfhost_exports.py),
and
[`hia_selfhost_owned_elf.py`](https://github.com/TrillionniumFoundation/Hepta/blob/f33d8da316de8fdf27b504371f1a5310997ff548/tools/hia_selfhost_owned_elf.py).
The new profile extends these mechanisms without changing the existing locks.

The ordinary Core payload limits remain 128 functions, 1536 blocks, and 8192
instructions. Flattening a collection of modules still encounters these limits.
The current legacy comparison checks the exact boundary and first refused size
for all three tables, six existing kernel/VFS sources, scalar export and refusal
baselines, and a legacy allocator object. These observations establish equality
for the recorded inputs, not a formal equivalence proof for every possible Core
program. Nor is the sum of separate VFS source sizes a proof that every possible
deduplicated composition exceeds a bound.

## Source contract

Use the separate `hepta.hia.program.link-scalar.v1` profile and `selfhost_elf`
target. An export list is mandatory. Imports appear between that list and the
function definitions:

```text
hia-asm.v1 hepta.hia.program.link-scalar.v1 selfhost_elf
exports(native_caller)
import native_add(u64,u64) -> (u64) effects()
fn native_caller(a:u64,b:u64) -> (u64) effects() entry(start)
block start(a:u64,b:u64)
  result:u64 = call(a,b) {"function":"native_add"}
  ret(result)
end
```

The provider independently declares `exports(native_add)` and defines the same
parameter types, result type, and effects. Imports take type names rather than
parameter names. The current profile admits 0 through 6 non-unit scalar
parameters and zero or one scalar/unit result. Scalar types are `u64`, `usize`,
`u32`, `u8`, `bool`, `u16`, `i64`, `isize`, `i32`, `i8`, and `i16`. `readbuf`,
`mutbuf`, `buffer`, and `chain` cannot cross this boundary. A seven-parameter
provider is refused; its signature is never truncated to six parameters.

Each object has at most 64 imports and 128 exports. Names must be unique in their
applicable namespace, imports must not collide with local function names, and
each declared import must be used. A caller's declared effects must include the
effects on its import. Before linking, every import must match exactly one
provider with the same ordered parameters, result, and effect bitmask. Exact
effect equality is deliberately stricter than accepting a provider effect
subset. Cross-object dependency cycles are refused, preserving the existing
bounded, acyclic call premise conservatively at the object level.

`alloc` is refused throughout this profile. Reserved allocator and loader-hook
names are refused. There is no C runtime exemption in the undefined-symbol
check: an import requires a canonical HIA provider, and the final linker is
invoked without C objects or libraries and with `--no-undefined`. Ordinary Core
allocation output remains unchanged and is only compiled, not invoked, in the
legacy compatibility check.

For an imported call, native HIA normalizes each typed scalar and places it in
`RDI`, `RSI`, `RDX`, `RCX`, `R8`, or `R9`. The existing scalar export wrapper
translates these registers to the provider's internal HIA slot ABI. A scalar
result uses `RAX` and is normalized to its declared type. The generated caller
retains the existing function prologue and its call-stack alignment. No pointer
or borrowed-view descriptor is disguised as a scalar contract in this slice.

## Native compiler and bootstrap provenance

[`hia-link-scalar-toolchain-lock.json`](../compatibility/hia-link-scalar-toolchain-lock.json)
pins the upstream authoring commit, producer executable, generated HIA sources,
compiler executable, and native prelink source. The source overlay and prelink
author are Python **source authors**. They output textual HIA. The native
producer and native successor compilers output the machine code. Neither author
constructs, concatenates, or patches the executable subject machine code.

The new compiler needs 129 functions, 1630 blocks, and 8972 instructions in its
own implementation. Its independent, closed compiler-source profile is
`hepta.hia.link-compiler.v1`, with private limits 192/2048/10000 and a 2 MiB
workspace. Its ordinary Core and scalar-link payload profiles retain
128/1536/8192. Input and output limits remain 1 MiB. The old Core compiler and its
admission behavior are not replaced.

The first native stage uses the already locked kernel producer's ordinary Core
input support and the header:

```text
hia-asm.v1 hepta.hia.program.v8 selfhost_exec
```

Successors consume precisely the same body with this independently declared
compiler-source header:

```text
hia-asm.v1 hepta.hia.link-compiler.v1 selfhost_exec
```

This is a recorded one-line header adaptation, not a kernel-tlb input or an
unreported relaxation of old Core limits. The seed and three native successors
are run with an empty `PATH`; their complete executable bytes must be identical.
There is no new external bootstrap seed.

| Pinned artifact | SHA-256 |
| --- | --- |
| Original Core native compiler | `87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54` |
| Existing native kernel producer | `b19fe9a9388a8f1fee38dda4549a7728ec88265d6cc51a571737afeb7e190a78` |
| Seed-header compiler HIA | `5b5b3d3c07625ae55f0e537c6bb3b6cd5cded6dff590fdc13daa7298fd039e3f` |
| Successor-header compiler HIA | `5f0ad3e98b3587ee8ffd95886f0c8daea1e84081025aa086e96f159c04d52bf7` |
| New compiler, all four stages | `399b766d97008563dcc2d1d504b4c1f056e5ea9e79ced34fe869f01a53427936` |
| Native prelink HIA | `56a9c077bd80d6261289c10d6b3cc00b66c7f404b5fb1441d6aba1b783d9528e` |

## Compiler-owned ELF representation

The compiler emits ELF64 x86-64 `ET_REL` objects with exactly these eight section
entries: null, `.text`, `.symtab`, `.strtab`, `.shstrtab`, `.note.GNU-stack`,
`.rela.text`, and `.hia.abi`. The gate checks the canonical compact layout,
alignment, zero padding, section fields, bounds, and nonoverlap. It does not
accept arbitrary additional executable, data, loader, or dynamic sections.

An imported call has an actual undefined global `STT_FUNC` symbol. Each external
call uses an `E8` instruction and an `R_X86_64_PLT32` relocation on its four-byte
operand, with addend `-4`. The prelink operand is zero. Relocations must be in
strictly increasing, nonoverlapping operand ranges. Every relocation targets a
declared imported symbol, and every import's compiler-recorded call count must
equal the actual number of matching relocation entries. The gate does not infer
a signature merely from an undefined symbol name.

The `.hia.abi` header is 32 bytes: eight bytes `HIALNK01`, then little-endian u64
version `1`, record count, and stride `320`. Each 320-byte record has this form:

| Offset | Field |
| --- | --- |
| 0 | u64 kind: 1 import, 2 export |
| 8 | u64 name length, 1 through 128 |
| 16 | u64 parameter count, 0 through 6 |
| 24 | u64 result type tag, including 0 for no result |
| 32 | u64 effects: read 2, write 4, trap 8; alloc 1 forbidden |
| 40 | Sixteen u64 parameter type slots; unused slots zero |
| 168 | 128-byte name storage; unused bytes zero |
| 296 | Actual ELF symbol-table index |
| 304 | Actual imported call/relocation count; zero for exports |
| 312 | Reserved u64, zero |

Exports precede imports. Names are bound byte-for-byte to `.strtab` and the
actual symbol table. Export symbols must describe nonempty ranges within the
real `.text`; imports must be undefined symbols with zero value and size. An
ordinary legacy object without this representation is refused even if it has a
similarly named scalar export.

## Native prelink API and refusal codes

[`src/hia_scalar_prelink.hepta`](../src/hia_scalar_prelink.hepta) is compiled by
the original locked Core compiler. Its default entry is the existing
`(readbuf, mutbuf, mutbuf) -> u32` interface. This use of the old local transport
ABI does not create borrowed-view imports in the new profile.

The input is the actual ELF bytes in a checked envelope: `HIALST01`, u64 object
count, `(offset, size)` u64 pairs, and contiguous complete objects. There are 1
through 16 objects, each at most 1 MiB, at most 1024 metadata records across the
bundle, and a total envelope limit of 16 MiB. Output is exactly 256 bytes and
workspace exactly 65536 bytes. Raw host buffers and the executing stack must be
valid, disjoint, and accessible for the stated accesses; the transport supplies
that premise.

The qualification maps the complete input envelope as read-only memory with
canaries and checks all bytes after every native gate invocation. Gate refusal
leaves the complete output unchanged. The workspace may change on refusal. On
success, output contains the acceptance marker, object/record/relocation counts,
and a topological object order. The caller must consume the same accepted input
bytes when linking; the qualification freezes and rereads those files.

| Return | Meaning |
| --- | --- |
| 0 | Accepted object bundle |
| 1 | Wrong output or workspace size |
| 2 | Envelope magic, count, extent, contiguity, or trailing bytes |
| 3 | ELF64 identity or object header |
| 4 | Canonical section layout, extent, fields, or padding |
| 5 | Metadata version, types, limits, reserved fields, or forbidden hooks |
| 6 | Actual symbol/string/metadata binding |
| 7 | Relocation kind, addend, operand range, target, or call-count binding |
| 8 | Import/provider type, arity, result, or effect mismatch |
| 9 | Duplicate provider |
| 10 | Missing provider |
| 11 | Object dependency cycle |

Checks run in the implementation's fixed order; malformed input with several
defects reports the first observed refusal. The table describes the complete
API, not a claim that every return branch has an independent device test.

## Linking, observations, and trust boundary

GNU `ld` performs relocation after native admission, with `--no-undefined`,
`-Bsymbolic`, and `-z noexecstack`. This slice is not a replacement for the ELF
linker. Each final object `.text` is compared byte-for-byte with the compiler
output, allowing only the exact declared four-byte rel32 operands to change.
The host computes expected displacement bytes for comparison only; that shadow
buffer is never used as the executable subject. The linked shared object must
have no undefined symbols or dynamic relocation sections. The complete mapped
`.text` must equal the final ELF before any scalar call is credited.

`ctypes` supplies the scalar host-entry arguments. The observed provider call is
an instruction inside the compiled HIA caller. Python is the build, input,
linker, and observation harness, not the implementation of either scalar
function or the prelink gate. Existing system loader and allocation operations
belong to this explicitly external test transport.

The gate binds metadata to the actual ELF's names, symbols, and declared
relocation ranges. Four negative controls are authored as different HIA
compilers and then executed natively to emit a wrong addend, metadata symbol
index, metadata name, or metadata call count. Their subject `.text` must remain
identical to the correct caller. They do not patch a machine-code fixture.

This is **not** a proof that arbitrary machine instructions implement their
declared type or effect, nor cryptographic provenance for hostile, jointly
forged code and metadata. Source identity, the locked compiler chain, native
type/effect checks, canonical object admission, and postlink byte observations
form the stated empirical trust boundary. Formal compiler correctness and
formal object provenance remain open. `usize` and integer tags do not authorize
pointer dereferences across modules.

The qualification also records precise source, native producer, Core compiler,
new compiler, Python, and binutils identities and rereads them. Source authoring
must reproduce the committed prelink HIA exactly. Original Core comparison
performs no subject calls. No recorded process timeout is a successful case.

## Reproduction

First prepare the already documented locked Core compiler and kernel compiler
using [build.md](build.md). `HEPTA_LINK_SCALAR_UPSTREAM_ROOT` must be a clean
checkout of upstream `f33d8da316de8fdf27b504371f1a5310997ff548`. Use new output
directories; existing directories are deliberately refused.

```sh
make bootstrap-hia-link-scalar \
  HEPTA_LINK_SCALAR_UPSTREAM_ROOT=/path/to/pinned-hepta-core \
  HEPTA_KERNEL_COMPILER_DIR=/path/to/qualified-kernel-compiler \
  HEPTA_LINK_SCALAR_COMPILER_DIR=/path/to/new-link-scalar-compiler

make test-native-hia-scalar-link \
  HEPTA_COMPILER=/path/to/qualified-core/native-compiler \
  HEPTA_KERNEL_COMPILER_DIR=/path/to/qualified-kernel-compiler \
  HEPTA_LINK_SCALAR_UPSTREAM_ROOT=/path/to/pinned-hepta-core \
  HEPTA_LINK_SCALAR_COMPILER_DIR=/path/to/new-link-scalar-compiler \
  NATIVE_HIA_SCALAR_LINK_OUTPUT=build/new-native-hia-scalar-link-run
```

The test target requires the main Make include and dedicated workflow to exist
and freezes them along with the source dependencies. Bootstrap and test reports
remain separate. The intended final suite has four actual cross-object call
profiles, fourteen compiler refusal inputs, sixteen native gate observations
(including four compiled emitter controls), and eighteen exact Core comparison
inputs. These are different kinds of evidence, not additive Linux subsystem
coverage. The release archive's report and summary determine which runs
actually completed and keep development failures separate.

## Remaining work toward VFS composition

This supplies independent scalar compilation and cross-object calls. It can
support future extraction of pure scalar helpers, but existing owners use
borrowed views and state/resource contracts that this profile deliberately
rejects. Completing that path requires an independently typed borrowed-view
module ABI, borrow/effect/lifetime validation across providers, alias and owner
identity rules, and a real combined VFS execution with its existing semantics.
It also requires deciding how a view-bearing host entry imports scalar helpers;
the current new profile only exports scalars. Scalar success is not credited as
three-view composition or general arbitrary-object linking.
