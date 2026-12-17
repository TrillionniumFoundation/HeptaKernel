# Brk data-admission component stack analysis

The original stack Analyzer accepts the two new brk roots in the retained
94-object analysis image. The ordinary admission root requires 29,248 bytes
under the unchanged policy. The composed VM root requires 76,864 bytes, so it
does not fit the 65,536-byte boot comparison. It fits the 262,144-byte syscall
comparison only as a component bound: the actual external assembly caller,
interrupt or exception nesting, and task/MM lifetime obligations are outside
this result.

## Exact retained result

| Requested export | Reachable functions | Reachable instructions | Direct CALL sites | Component bound | Bound including incoming CALL | Original policy requirement |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `native_disk_init_brk_data_admission` | 10 | 2,709 | 73 | 8,376 B | 8,384 B | 29,248 B |
| `native_disk_init_brk_data_syscall` | 181 | 58,465 | 1,083 | 24,248 B | 24,256 B | 76,864 B |

The component bound starts at the exported wrapper and excludes the return
address pushed by its external caller. The next column adds that single
8-byte CALL return address. The final column applies the original policy
`3 * incoming_call_inclusive_bytes + 4096`; neither the multiplier nor the
reserve was changed. The two closures together contain 191 functions,
61,174 instructions and 1,156 direct CALL sites.

| Requested export | Boot comparison, 65,536 B | Syscall comparison, 262,144 B |
| --- | --- | --- |
| `native_disk_init_brk_data_admission` | Fits; policy margin 36,288 B | Fits; policy margin 232,896 B |
| `native_disk_init_brk_data_syscall` | Does not fit; policy deficit 11,328 B | Fits; policy margin 185,280 B |

These are capacity comparisons, not authorization to install either root on
one of those stacks. In particular, the larger root's positive syscall margin
does not include a real assembly caller's existing stack debt. The analysis
does not bind a new boot image or prove that the intended syscall route is
actually wired to this object.

The raw result is `brk-data-component-stack-01/report.json`: 1,674,232 bytes,
SHA256 `ffe593f93e7212ae611a24e6af005d90b7b5e6ba3b944e15793ee86557cbdd9e`,
Git raw-byte identity `b5ad76a5f1c2278183db256cb2ca5f5b805f1ebb`.
It is retained without JSON reserialization in the evidence archive described
by [archive-manifest.json](../validation/brk-data-component-stack-8180/archive-manifest.json).
The full decoded transcript is retained in the same archive: 37,511,547 bytes,
SHA256 `d41f5d5addd1a0b639ee7f7260cd6fb011d71898d219d90aa1962e38856b4a8e`.
Those raw identities identify archived original bytes; they do not assert
that either large file was separately uploaded as a Git blob.

## Complete image and object binding

The analyzed ELF is the already linked `brk-data-analysis-01/analysis.elf`:
2,503,400 bytes, SHA256
`d244d1d1bb50e16ddc46eb1d134fb51fb448a78d7af302feb4ddda3324629a12`,
Git identity `c332645e7c3add748f8510090d72674df982d8e2`.
The observer independently rereads its 94 original objects, 104 exported
symbols, 93 import records and 130 external CALL relocations. Each original
CALL relocation is decoded and matched to its exact linked displacement;
all remaining bytes of each object's `.text` must be unchanged. The complete
metadata sections, both symbol tables, object spans and linker padding are
also checked. The 94-object graph and its earlier linker result remain
unchanged.

One pinned original objdump observation decoded all 2,424,255 bytes of `.text`
at base 8192 into 377,265 instructions. The observer binds every decoded raw
instruction to the ELF bytes, including 114 padding instructions. The entire
decoded image contains 7,201 direct CALL sites and 12,769 direct branches;
the stack proof covers the two requested reachable closures rather than
every export in that image. It records 316,091 decoded instructions outside
those closures.

The full image retains two indirect `CALL RAX` instructions outside the
requested closures: `0x129f7e` in `original-32` and `0x134f1b` in
`original-42`. They are neither removed nor accepted by an expanded model.
The unchanged Analyzer would refuse an analyzed path that reached either
unsupported transfer. All 94 objects remain in the image and byte binding.

## Unchanged stack model and execution boundary

The source for the original Analyzer is pinned to Git blob
`21dc285a6edaff200e0207a59ad6c95a097646c6`; the original policy is
`69d99ca24efd3b8eae23675a713657bfe5342869`. The previously reviewed helper is
`6e9e75f1a4e3293e481e36c28636c350fd8a39bc`. The new observer loads verified
source bytes and selects the same unchanged Analyzer definitions. It does
not import a runtime builder or execute the original module's main routine.
The constructor remains `Analyzer(decoded, spans, {}, None, 262144)`.

The result reports zero recursive calls, inconsistent stack merges, and
unknown reachable stack effects. The reachable closures contain 303 recorded
UD2 boundaries, three under the ordinary root and 300 under the VM root.
These are synchronous trap boundaries in the original model. They do not
prove trap unreachability, trap-handler stack demand, interrupt nesting or
general machine-value semantics. Mnemonic and operand interpretation relies
on the pinned objdump transcript; this work does not claim a complete CPU
semantics proof.

The original observation and the Analyzer run both passed on their first
attempts. The observation invoked exactly one fixed readonly objdump process.
The Analyzer run consumed that saved output and invoked no further tool
process. Both operations made zero compiler, linker, subject, provider,
native-library, prelink, source-model or guest calls. This work did not repeat
the earlier four compiler calls or static linker call that produced the
retained inputs. All 116 input and saved-output identities in the raw report
were reread before the result was accepted.

The new tools are
[`check_disk_init_brk_data_component_stack.py`](../tools/check_disk_init_brk_data_component_stack.py)
and [`inspect_disk_init_brk_data_text.py`](../tools/inspect_disk_init_brk_data_text.py).
The archive also retains their exact source, the static preflight, original
Analyzer and policy, complete input objects and ELF, raw objdump streams,
decoded transcript, and unmodified raw report. The archive custody map binds
every logical original path to its full raw bytes; transport verification is
separate from the stack claim.

## Remaining integration obligations

This result does not establish a real current task, authenticated policy
snapshot, stable MM reference, correct lock or lifetime ownership, physical
publication behavior, syscall acceptance, or compatibility with all Linux
memory-growth behavior. It does not qualify the whole boot, syscall, IRQ or
fault stack. Those flags remain false in the raw report.

The next stack-specific obligation is to bind the actual outer call sites and
their existing RSP debt to the intended component graph. A later integrated
image must retain the same relevant object bytes or obtain a new exact-byte
analysis, and must combine the real caller and exceptional paths under the
existing policy. The ordinary and VM bounds above remain useful inputs to
that work without replacing it.
