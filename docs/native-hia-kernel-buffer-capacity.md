# Kernel-buffer capacity and layout source review

This is a read-only source assessment of draft d09a9adb, followed by one
source-authoring scope correction. No authoring module, Python AST parser,
native compiler, native subject or guest was executed. The earlier report.json
continues to describe the original d09a9adb file bytes; capacity-review.json
identifies the revised authoring file separately.

## Preliminary layout and the 11,000-instruction scope

At fixed upstream 565ee9bb13c06e6aaf748611747617379b76c4c2, candidate_layout
uses CANDIDATE_INSTRUCTIONS only in its conservative relocation-bound sum.
The address allocation uses fixed function, block, relocation and export
capacities. Therefore the draft's preliminary call at 10,000 instructions
and actual kernel-seg authoring at 11,000 produce the same export table base,
1,192,464. No incorrect export address was found in this pinned formula.

The author is nevertheless corrected so both calls run inside the same
11,000-instruction patch scope. This also checks the stronger 15,418 relocation
bound at the preliminary call. The prior preliminary bound was 14,418.
Neither the 16,000-record relocation allocation nor any public/compiler
capacity changes.

## Mode 208

The new flag occupies [208,216), beside the existing kernel mode [200,208).
The relocation counter occupies [224,232). The fixed Core source and appended
kernel modules contain no prior explicit access to word 208. All of these
fields lie inside the existing full [0,256) clear at every semantic pass and
the [0,2048) state reservation.

The draft also explicitly writes zero to word 208 before selecting any source
header. Old kernel-seg and Core modes therefore select zero even after prior
new-profile input in reused compiler scratch. This is a source-level lifetime
argument; a dirty-workspace native observation has not been performed.

## Fixed workspace geometry

All starts and ends below are derived by independent arithmetic from the
pinned allocation formula, not by executing candidate_layout.

| Region | Begin | End, exclusive |
| --- | ---: | ---: |
| state | 0 | 2,048 |
| functions | 4,096 | 65,536 |
| blocks | 65,536 | 720,896 |
| SSA slots | 720,896 | 753,664 |
| argument scratch | 753,664 | 754,688 |
| relocation records | 754,688 | 1,010,688 |
| call graph | 1,010,688 | 1,047,552 |
| call marks | 1,047,552 | 1,049,088 |
| capabilities | 1,049,088 | 1,098,240 |
| block kinds | 1,098,240 | 1,100,288 |
| temporary capability | 1,100,288 | 1,100,304 |
| work queue | 1,100,304 | 1,102,352 |
| origins | 1,102,352 | 1,104,400 |
| block origins | 1,104,400 | 1,137,168 |
| value names | 1,137,168 | 1,186,320 |
| block names | 1,186,320 | 1,192,464 |
| exports | 1,192,464 | 1,198,608 |

The fixed workspace ends at 2,097,152, leaving 898,544 unused tail bytes.
No table is added. The metadata writer uses the original export table.
Unlike the full views compiler, this draft does not import its separate
160-byte import table or 24-byte private relocation representation.

The unchanged relocation bound is:

192 + 11,000 + 2 * 2,048 + 128 + 2 = 15,418 <= 16,000.

The original compiler's compact relocation records remain 16 bytes each.
Public object RELA records, if emitted by an old mode, retain their independent
24-byte ELF format. New kernel-buffer objects have zero external relocations.

## What can and cannot be concluded about source shape

A text inventory of the committed predecessor HIA source, blob
b917abaa19b0e39c0f1713579da1480c616ca0e2, counts exactly 137 functions,
1,911 blocks and 10,033 operations. These are predecessor counts.

The new author appends six function definitions: four exact view helpers, the
renamed record emitter and the metadata writer. Under the fixed composition,
the source definition total is therefore 143, below the 192-function cap.
This is not a measured generated-HIA or native-compiler result.

The predecessor leaves 137 blocks and 967 operations below its fixed limits.
Changing existing function bodies and adding helpers also changes authoring
CFG compaction. The final new block, operation, per-function SSA and byte
counts are deliberately **not estimated** here. Actual authoring must still
pass all existing limits:

- 192 functions, 2,048 total blocks, 11,000 operations;
- 2,048 SSA slots and 256 blocks per function;
- 262,144 Core nodes;
- 16,000 relocation records;
- 1 MiB source, 1 MiB output and 2 MiB compiler workspace.

The existing source-generation and native admission gates remain in place.
A source draft exceeding any gate must be revised within those limits.

## Conditions for predecessor object identity

The new profile token is appended after the two selector tokens, preserving
all old token numbers and old opcode intervals. It is 31 bytes, within the
existing 32-byte exact-keyword limit. Its punctuation is not admitted as an
ordinary Core identifier, so it does not take the name of a previously valid
function, block or module identifier.

For old inputs, flag 208 must remain zero through every pass. Old scalar
validation, register transport, opcode lowering, raw-entry selection and ELF
section production must then select their original behavior. Added helper
functions belong to the compiler implementation; they must not be emitted as
extra code in predecessor subject objects.

This reasoning is necessary but does not replace actual comparison of the
35 original operation objects, both selector objects, and retained Core
outputs/refusals. A rebuilt compiler has a new identity; the comparison target
is the predecessor subjects, not equality between old and new compiler
executables. Production locks and ordinary native gates remain unchanged.
