# Conditional stack bounds for the inactive brk admission graph

The exact 96-object analysis image has a completed, synchronous component stack
analysis for three public entries. The composition needs **82,432 bytes** under
the retained capacity policy. It therefore exceeds the 65,536-byte boot capacity
by **16,896 bytes**. Its margin against the 262,144-byte syscall capacity is
**179,712 bytes**, before adding an actual assembly caller or interrupt nesting.

This is an inactive graph and a component result. It does not establish a
qualified boot path, syscall route, task owner, physical transaction, or complete
Linux implementation. Full Linux acceptance remains **HOLD**.

## Exact results

The retained rule is `3 * (component_bound + 8) + 4096`. The extra eight bytes
are the incoming CALL return address; every internal CALL separately contributes
`caller_debt + 8 + child_bound`.

| Public entry | Component bound | With incoming CALL | Required standalone capacity | Boot margin | Syscall margin |
| --- | ---: | ---: | ---: | ---: | ---: |
| `native_disk_init_brk_mlock_admission` | 9,592 | 9,600 | 32,896 | 32,640 | 229,248 |
| `native_disk_init_brk_mlock_syscall` | 26,104 | 26,112 | 82,432 | **−16,896** | 179,712 |
| `native_linux_may_expand_vm` | 2,696 | 2,704 | 12,208 | 53,328 | 249,936 |

The admission entry reaches 20 functions, 4,419 instructions and 106 direct CALL
sites. The composed entry reaches 190 functions, 61,416 instructions and 1,118
direct CALL sites. The expansion entry reaches three functions, 530 instructions
and nine direct CALL sites. Their combined analyzed set contains 213 functions,
66,365 instructions, 1,233 CALL sites and 419 synchronous UD2 boundaries.

## Original inputs and observation

The image is the original 2,570,128-byte static link with Git blob
`2c3ef2b9698541d911b101fbf70375021470ad4a` and SHA256
`bdcb3cbe6d3a70b6ef2ada494339e7909e4a52d576b17c5549ec383333625e4c`.
Its complete `.text` is 2,489,227 bytes. The graph has 96 objects, 107 public
exports, 93 import records and 130 resolved external CALL relocations.

One fixed read-only objdump invocation produced the original 34,412,285-byte
stdout. The retained command used an empty PATH, `LC_ALL=C`, and the exact tool
SHA256 `96afb8521834982d0e711b5d6e9785252bf82129fb0106b93a6bd54d83fae11f`.
The complete decoded transcript is 38,559,946 bytes and contains 387,558
instructions. Every decoded byte maps to the original linked `.text`.

The original observation receipt is Git blob
`1b1b98018fdee26fe3bfae15aff436d7cf9b9b9b`. The original stack receipt is
`3910fb0d304314ce1be14ae6a7492ad0ea32de63` (1,827,027 bytes), with SHA256
`09cc73ecf490100e9c17a053f54128b03c2bd8dd09a8c411fbd668aa940ce546`.
They are preserved without parsing and reserializing the original JSON.

The stack analysis used the unchanged Analyzer source
`21dc285a6edaff200e0207a59ad6c95a097646c6`, unchanged helper
`6e9e75f1a4e3293e481e36c28636c350fd8a39bc`, and unchanged policy
`69d99ca24efd3b8eae23675a713657bfe5342869`. Its 17 selected AST nodes are the
original eight definitions, eight constants and `future.annotations` directive.
The checked subset was loaded from the same verified source bytes; there was no
runtime-builder import or bytecode-cache lookup.

## What the independent audit checks

The separate audit reads existing files only. It compares the complete image,
all 96 original object texts, the four concatenated metadata sections, both
linked export tables and every resolved external CALL operand. It compares every
saved decoded row against the original objdump line and the corresponding image
bytes, and independently reads relative-control displacements from those bytes.

For the reported reachable functions it reconstructs direct CFG ownership,
callee closure, return and UD2 counts. It reads each local allocation from the
original frame prologue, including successive chunks used by larger frames,
propagates the integer debt of the saved push/pop/leave operations through the
recorded CFG, and checks every reported CALL sum and resulting maximum. It also verifies the
original selected AST fingerprints without executing that AST, then rereads the
complete input files.

Ordinary instruction mnemonics and operand renderings remain attributed to the
retained objdump. Neither this audit nor the original component analysis proves
general machine-value semantics or arbitrary memory safety. Reading a stack
probe instruction does not establish that its memory access succeeds.

The independent audit does not rerun objdump, Analyzer, a compiler, linker, HIA
interpreter, subject entry, provider, native library, or guest. Its development
attempts are retained separately: rejected assumptions about unannotated legacy
objects and multi-chunk prologues changed only the independent audit. They did
not modify the original objects, sources, Analyzer or receipts.

## Remaining limits

Complete decoding is broader than stack qualification. Of the 387,558 decoded
instructions, 321,193 are outside the three analyzed root closures. Two retained
architectural indirect CALLs are explicitly outside those closures. Reaching
either would require a separate proof. The 116 decoded linker-padding
instructions also do not create a runtime entry qualification.

UD2 ends the synchronous analysis before exception entry. Fault handlers,
interrupts, NMI, SMP and nested entries are not included. Actual assembly caller
debt, stack allocation ownership and runtime call-site binding remain separate
obligations. Fitting the standalone syscall capacity does not close them.

## Raw evidence

`validation/brk-mlock-component-stack-8180` contains the original receipts,
independent review, exact tool sources and source-review records. Its archive
includes the complete original stdout and decoded JSONL, not selected excerpts.
The archive manifest supplies the original path and full byte identity for each
logical file. To reconstruct it, order the base64 parts by `raw_offset`, decode
and concatenate them, verify the archive SHA256 and Git identity, then verify
every regular tar member using `custody.json`. Original JSON must be copied as
bytes rather than rewritten through a floating-point JSON representation.
