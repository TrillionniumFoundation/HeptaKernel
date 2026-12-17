# Shared-VM candidate object graph and static link

The candidate graph closes the object-level dependency gap between the composed
HIA shared-VM / usercopy sources and the retained provider objects. It contains
93 objects with 102 unique exports, 93 import records and 130 external CALL
relocations. Every import has one matching provider. Complete metadata
signatures, including parameter kinds, return kind, effects and contract, are
checked. The three privileged terminals use their fixed original object and
complete code identities instead of invented metadata.

The source and original compilation of the two new frame objects are described
in [the frame compilation report](disk-init-shared-frame-compilation.md).
This report covers offline object selection and one static link. It does not
activate the graph as the kernel runtime.

## Object selection

The fixed original runtime has 90 objects. This candidate retains 84 of them,
replaces six v1 objects and introduces nine exact v2 objects. The six retired
indices are 60 (old ownership), 61 (old publisher), 63 (old VM frame),
69 (old usercopy planner), 75 (old usercopy frame) and 76 (old transfer).
The new graph includes the two composed frame objects, v2 publisher and
transfer, shared usercopy planner, combined ownership checker, and the three
brk model objects. Five shared-VM providers are identical to existing original
objects 53, 54, 55, 58 and 59 and are deduplicated by complete bytes.
The two archived copies of combined ownership also match exactly.

The original runtime source is `255dbe3992576596bbbf57732f1fc01cb13714db`.
Its previously qualified results remain historical evidence for that exact
runtime. Reusing its object bytes does not extend its runtime qualification to
this candidate. Seed, initial-task owner and an assembly caller are absent from
this 93-object selection.

## Checks and exact evidence

`tools/check_disk_init_shared_frame_graph.py` reads the original object selection,
frame compilation outputs and fixed provider archive observations. It saves all
93 selected objects and an unmodified JSON report. It executes no compiler,
linker or subject. A separate reviewer independently parses all 99 original or
new object inputs, all 93 saved objects, 118 original input identities, metadata
bindings and every declared CALL relocation.

`tools/link_disk_init_shared_frame_analysis.py` then invokes the pinned original
GNU linker once with `-shared --no-undefined -Bsymbolic -z noexecstack -e 0`.
The result is a non-entered `ET_DYN` analysis image with entry address zero.
All object code bytes are preserved except the exact four-byte operands of the
130 declared CALL relocations; each patched displacement is recomputed against
its bound target. There are no unresolved symbols or remaining dynamic
relocations. Linker alignment gaps are recorded separately as raw bytes. The
link report makes no instruction-semantics claim about those gaps.

| Artifact | Bytes | SHA-256 |
| --- | ---: | --- |
| Graph report | 359,770 | `b636ec090cb009d9941ba49a98d6c35f820a2240c268c480f9a4df4ace472307` |
| Static link report | 93,629 | `2e1808e788cbb3e54c274ae9760cea3d3975c563920c5637d69107570370073b` |
| Analysis ELF | 2,465,744 | `ecf71046f665cb712d1906c70a9d4d2a0baeed9fbe6ef1ac3fca95cc1d191b0e` |

The complete original graph and link output directories, source checkers,
independent review, fixed provider readback inventory and its retained native
build prefix are preserved in the archive under
`validation/shared-frame-candidate-graph-8180`. The archive manifest records each
original path, mode, length, SHA-256 and Git blob identity. Raw JSON files are
copied as bytes so that unsigned 64-bit values remain exact. Base64 parts are
transport, not executable files.

Two earlier read-only observation mistakes are retained: the original provider
archive reader initially expected `PASS` where the original native build report
actually says `COMPILED`, and the independent graph reviewer initially applied
the renamed-object section layout to a pre-rename terminal. Corrected readers
preserve the original reports and objects; neither change modifies any compiler,
runtime validator or profile gate.

## Component stack evidence and remaining runtime work

The separately retained [component stack analysis](disk-init-shared-frame-component-stack.md)
decodes the complete analysis text and applies the unchanged original analyzer
to eight specific entry closures. It retains two indirect calls outside those
closures. The analyzer would refuse them if a requested closure reached them.
The stack results are conditional on the selected entry and incoming CALL;
actual assembly caller debt and interrupt/exception nesting are not included.

Runtime integration still requires the real seed and owner storage lifetime,
authenticated current-task/MM/credential inputs, exact outer callsites, complete
stack bounds, real physical publication/zero/transfer transaction qualification
and architectural return evidence. Original native-profile gates and validators
remain unchanged. No library is loaded, no provider or subject is entered, no
guest is run and no main-runtime CI is activated by this work. Whole Linux
acceptance remains `HOLD`.
