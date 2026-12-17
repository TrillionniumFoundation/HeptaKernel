# Shared frame roles: original compiler object evidence

The inactive v2 VM and Usercopy sources were accepted by their unchanged
released HIA producers. Each source was compiled twice with an empty `PATH`.
All four original compiler processes returned zero, all four stderr files
are empty, and each pair of complete object outputs is byte-identical.

This work produced relocatable objects. It performed no linker invocation,
native prelink entry, native-library load, provider call, subject entry or
guest run. It does not activate the default runtime or establish physical
ownership, current-task/MM authority, or a whole-runtime stack bound.

## Exact sources and actual objects

The source package is frozen by delivery manifest
`038ab67adc518142a51ca15ed455c3acdf47091c` and was published in commit
`a1b2456ea811c98efc8f4b9c272c6d9cffa1b660`. The compile input snapshots are
complete copies of those exact two HIA sources, two ABIs and the conditional
source proof. The source author and its historical source-only receipts
remain unchanged; this document records the subsequent object evidence.

| Component | Source bytes | Source Git blob | Object bytes | Object Git blob |
| --- | ---: | --- | ---: | --- |
| VM frame, coordinator and initializer roles | 219748 | `975bce3a9f52088cfe7e2e9dbd2a0ec1503813f3` | 147008 | `c68c65e811b9103b52701257bf2d8b0de4a69211` |
| Usercopy implementation and stable caller role | 170566 | `12819922a710da924a48b6136957bd754a074a7d` | 120864 | `5afd419583bc720cd5202812ba993143eb041694` |

The complete VM object SHA256 is
`e8913b33f1aba36ad88dcc4ae019864874a7e16a299b1f260aaa6d1b482c8c83`.
The complete Usercopy object SHA256 is
`55e2b3ddac9bf6083f72c987a419c3c578f7a7384c9fc9478475947aeb6625e2`.
These objects are new outputs. Retained original HIA function bodies do not
make these newly built whole objects identical to predecessor runtime
objects.

| Object content | VM | Usercopy |
| --- | ---: | ---: |
| Complete `.text` bytes | 139853 | 111607 |
| Public exports | 5 | 2 |
| Undefined import records | 11 | 19 |
| Total metadata records | 16 | 21 |
| Complete metadata bytes | 5152 | 6752 |
| External direct-CALL relocations | 19 | 35 |

VM text SHA256 is
`7fec96630fbb4bced3e26ef36f47ded37d8ad7e989f7db927de0532735e7287a`;
Usercopy text SHA256 is
`b000d4d78308bd38f98946e8b70c5932ee9cf75846377cc11805550f0492ed32`.
VM metadata SHA256 is
`28659bfc85502673e7cd299d8496a131ab19c7719d5ac9b6fba76a536ceadf3e`;
Usercopy metadata SHA256 is
`2ff312b3379a931dfceaf13b88d57f6586f8fec148e4ad9e8db853a7c8f36e0b`.

## Original producers and bounded process scope

The VM producer is the original 885855-byte binary with SHA256
`e8f98924d8bef0afab70db03a9dc8db6f729724b64da0606b76dc55f2742290b`.
The User producer is the original 885245-byte binary with SHA256
`8451ca285c6eba5f79db672b3ed110d23ccec55d3ebf9807545d555f08397d5a`.
No compiler, lock, effect rule, privileged import allowlist or producer
binary was modified or rebuilt in this task.

The exact selection binds the retained original VM 555-file and User
527-file releases to source `255dbe3992576596bbbf57732f1fc01cb13714db`,
run `49768412257`, artifact `17003328898`. The adapter checks both complete
file sets, original release and qualification records, source-input and
artifact identities, and all four byte-identical compiler generations.
It copies the unchanged final producer bytes into the fresh output tree
and rechecks them after use. The independent static review subsequently
reread all 1082 original release files as well.

The actual process order was VM compile 1, VM compile 2, User compile 1,
User compile 2. Every child argv contains only its exact copied original
compiler path. Complete source bytes are supplied on stdin; the environment
is exactly `PATH=""`, `LC_ALL="C"`. The receipt retains each argv, cwd,
stdin identity, original stdout/stderr identity, start flag, timeout bound,
elapsed observation and exit code.

The parent observed outer adapter exit zero and a combined PASS JSON.
Separate outer stdout/stderr files were not saved. No empty outer stderr
file is inferred or invented. All eight actual compiler child stream files
are retained, including the four empty child stderr files.

## Stable roles represented in the objects

The VM object exports the three retained shared coordinator entries,
`native_disk_init_vm_frame` and `native_disk_init_anon_init`. Its metadata
is `.hia.vabi`, `HIAVMW01`, contract 3. Only the original anonymous
publication and zeroing ABI roles may be privileged external imports.
Their actual future provider bodies still require independent binding.

The Usercopy object exports both
`native_disk_init_shared_usercopy_frame` and
`native_disk_init_usercopy_frame`. Its metadata is `.hia.uabi`, `HIAUVW01`,
contract 4. Both exports have parameter IDs `[7,7,7]`, result ID 3 and
effects 30. The original assembly supplies raw160, copy4096 and context122880
in six registers and consumes an outer u32 control result. The full u64
syscall result remains in the saved raw-frame field at offset112.

The stable Usercopy role adds one local forwarding function; it does not
add an external relocation. The compiler emits two distinct original
public wrappers. Their actual text spans are `[111405,111506)` and
`[111506,111607)`. The new local call and both wrappers must be included in
any later complete call-chain and stack analysis.

The VM-frame and Usercopy transfer import names retain their existing
profile roles. Unique resolution to the frozen v2 providers is mandatory.
Same-named v1 objects must not coexist with their v2 replacements in the
selected graph. This compile-only receipt does not perform that resolution.

## Complete static observation

The reviewed adapter is the complete 24027-byte source
`9db079c9cea596c818119c425f3d9ce5ee15a585`. Its stable-role revision changes
only the exact source/review pins and User record/export counts. All twelve
function ASTs remain equal to the previously reviewed adapter.

For each exact object, the adapter checks the full ELF64 little-endian
x86-64 ET_REL layout: header, eight ordered sections, all extents and
padding, full string tables, null/local/public symbols, export spans and
all metadata bytes. It also applies the original profile's unchanged
`inspect_object` function and the original scalar `elf`/`sha` helpers as
verified pure AST definitions. It does not import their native harnesses.
The same verified Python bytes are parsed directly; an import cache or old
pyc file cannot replace those definitions.

All metadata kinds, names, argument slots, return types, effect masks,
symbol indexes, call counts and contract words match signatures derived
from the frozen source and ABI. Every one of the 54 external relocations
is checked for an in-range unique displacement, an unresolved `E8` CALL,
the expected undefined import symbol and the exact per-import multiplicity.
The relocation encoding is **R_X86_64_PLT32, numeric type 4, addend -4**.
An earlier independent adapter-review sentence called this encoding PC32;
that prose was imprecise. R_X86_64_PC32 is numeric type 2. Every actual
observer and adapter check has always required numeric type 4, so no
object or checker code was changed for this wording correction.

The independent post-run review used a separate standard-library parser,
not the adapter or original profile functions. It compared all 25 original
output files, their complete modes and identities, all four command-stream
relations, both complete object layouts, all 37 metadata records and all
54 relocations with the retained report. In total, 1108 source, toolchain,
artifact and reviewer-script files were reread before recording PASS.
It invoked no compiler, linker, objdump, native library or subject.

## Retained raw evidence

The actual compile report is the unmodified 317198-byte blob
`866723fbdcf630e87631e64ac2ba2677780a19f8`, SHA256
`75a773036d62ad7f44012320645599268e104e940422a1062f50e03af32bff32`.
Its 24 recorded artifacts plus that raw report form the complete original
25-file output tree, totaling 3812444 uncompressed bytes. The archive
preserves every one of those bytes, paths and file modes, including both
invoked compiler copies and all original object/stream bytes. The original
555/527 release inventories remain fully bound; the archive does not claim
to duplicate all those upstream release files.

The independent object review is blob
`79037212b15d35d518b5a305911dcd6bb560a723`, SHA256
`a77926509e4c6400c75731e2b6c5027ef94a0c01adaf1a7ec697965f9fe4a69b`.
Its final read-only script is
`05374b0f2a2b72c5a9d01095cbf05cf3be831c2b`.
The first execution of this separate Python review script stopped on its
own parser's omission of an empty `effects()` list in a private pure
function. That script and its actual captured failure text are retained.
The parser was corrected to treat the empty list as effect mask zero;
the second pure review returned PASS. Neither attempt reran a compiler
or entered, patched or replaced an object. The original four compiler
invocations all remain successful.

The source review, adapter review, original report, complete independent
review, both review attempts and archive transport identities are distinct
records. No original report or binary is reconstructed through JavaScript
JSON number serialization. Base64 archive chunks are storage transports
for the exact original ZIP bytes, not executable test results.

## Remaining qualification boundary

This closes compiler admission and structural original-object evidence for
these two frozen sources. It does not prove all emitted instruction
semantics, link or resolve the provider graph, satisfy a native prelink
gate, establish complete stack bounds, perform physical transactions, or
create a current-task/MM authority. No callback91 integration, new native
transaction harness, modified image or guest execution is included.
Actual boot wiring and full Linux acceptance remain **HOLD**.
