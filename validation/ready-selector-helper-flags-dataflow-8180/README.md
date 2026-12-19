# Static condition-flag definitions for the fixed ready helpers

This packet checks one limited property of the fixed f38/f39 machine instruction graph: every SETcc and Jcc flag operand has a guaranteed definition on every syntactic path that can reach that instruction under the stated normal-control model. It does not calculate predicate values or prove their equality to HIA predicates.

The first new dataflow invocation ended at terminal `12467b` with exit 0 and empty stderr. The source and all three complete inputs were read again without change. The decoder, objects, compiler, HIA, original project methods, CPU execution and guests were not run.

## Observed result

All 328 instructions are syntactically reachable from the two legitimate entries. The finite worklist took 355 node-processing iterations. After it converged, the method recomputed every incoming and outgoing equation and verified equality with the saved solution.

The result has **19 consumer instructions, 20 required flag reads, and zero undefined-use violations**. Each required flag has a single definite CMP or TEST origin. The complete report contains every instruction's incoming and outgoing origin sets, all predecessor and successor edges, all origin definitions, and every consumer obligation.

| Consumer .text offset | Instruction | Required flags | Reaching defining instruction |
|---|---|---|---|
| 0x11358 | SETB | CF | 0x11355 CMP |
| 0x11376 | SETBE | CF, ZF | 0x11373 CMP |
| 0x11394 | SETB | CF | 0x11391 CMP |
| 0x113e3 | JE | ZF | 0x113e0 TEST |
| 0x11469 | SETE | ZF | 0x11466 CMP |
| 0x11480 | JE | ZF | 0x1147d TEST |
| 0x1152e | JB | CF | 0x1152a CMP |
| 0x1155e | SETE | ZF | 0x1155b CMP |
| 0x11575 | JE | ZF | 0x11572 TEST |
| 0x115df | SETNE | ZF | 0x115dc CMP |
| 0x115f6 | JE | ZF | 0x115f3 TEST |
| 0x11660 | SETE | ZF | 0x1165d CMP |
| 0x11677 | JE | ZF | 0x11674 TEST |
| 0x11727 | JB | CF | 0x11723 CMP |
| 0x11787 | SETNE | ZF | 0x11784 CMP |
| 0x1179e | JE | ZF | 0x1179b TEST |
| 0x11988 | SETE | ZF | 0x11985 CMP |
| 0x1199f | JE | ZF | 0x1199c TEST |
| 0x11a37 | JB | CF | 0x11a33 CMP |

Offsets above are within the object's .text section. They are not process virtual addresses.

## Conservative analysis

The domain contains a set of possible last-origin events for each of CF, PF, AF, ZF, SF and OF. A merge takes the union of every predecessor's events. A flag is considered guaranteed defined only if its set is nonempty and every event in it is a definition. The `UNDEFINED` event category also includes facts that are unavailable to the proof, such as unknown incoming caller flags or an opaque callee's effects; it does not assert that the hardware necessarily contains an architecturally undefined bit at those points.

Both function entries start with unknown flags. The analysis begins with unreachable states elsewhere and computes a finite monotone fixed point. Conditional branch edges are both retained, without evaluating branch predicates or removing paths using HIA argument constraints. The f39 loop is therefore included without borrowing a termination or HIA induction proof.

The three shifts retain all relevant masked-count alternatives. Count zero preserves incoming origins. Counts 1 through 63 provide new CF/PF/ZF/SF definitions and leave AF undefined. OF is defined for count one and treated as undefined for larger counts. This union prevents the checker from manufacturing a new definition when a shift might do nothing.

The sole CALL is represented by its normal-return continuation with all six tracked flags made unknown. The intrinsic CALL instruction's flag preservation is not used as a promise about the callee. f39 is separately analyzed from an unknown entry state. Three UD2 instructions terminate their normal paths, as do the four RET instructions; no handler or nonlocal-return edges are invented.

## Connection to the original bytes

The complete original object, HIA source and decoded JSON are fixed by bytes, SHA-256 and Git blob identity. Python's exact integers retain all original JSON immediate values. The method verifies the ELF .text framing, the entire 1,998-byte helper interval and each of the 328 instruction byte spans.

For each instruction it independently matches the opcode family, including relevant group extension fields, to a small flag-effect table and compares that table with the saved decoder's annotation. Relative branch and call targets are independently recomputed from their signed encoded displacements and instruction end. This is a static data relation, not a second execution of the decoder.

The source's f38/f39 bodies and their 9/4 block names are retained as identity bindings. No HIA operations are interpreted, and the analysis does not borrow the separate 13-block relation proof.

## Meaningful checker controls

Nine small abstract control-flow graphs check the analysis machinery. They verify rejection of unknown entry flags, an undefined predecessor at a join, the count-zero preservation case, an OF read after a potentially larger shift, an opaque CALL clobber, and an undefined initial path through a loop. Positive controls cover a new defining comparison, a fresh writer after CALL, and a trap path with no normal join edge.

These are graphs of static origin-transfer classes. They are not machine programs, CPU simulation, HIA evaluation, or target runtime test cases. All nine outcomes are retained, including their full graphs, origin sets and violations where a refusal was expected.

## Conditions and limits

The result assumes entry at the two original function starts, intact fixed instruction bytes, and the admitted normal x86-64 instruction semantics. Each ordinary edge means that its instruction completed normally. A CALL continuation means a normal return to that precise continuation. The property does not establish mapped memory, lifetime, nonaliasing, saved-control integrity or callee termination.

Asynchronous interruption, exception recovery, nonlocal transfer, code mutation and entry into an interior instruction are outside this graph. A path that ends at UD2 is not asserted impossible; it simply has no modeled normal continuation.

Definedness is distinct from numerical correctness: this result does not prove that CF/ZF encode the intended HIA predicate, that a checked-shift trap is unreachable, that a returned u32 is canonical, or that the complete compiler/kernel is correct. Those remain separate relations. No previous runtime or 196-case stack qualification is inherited.

## ISA reference points

[Intel SDM Volume 2A](https://www.intel.com/content/dam/www/public/us/en/documents/manuals/64-ia-32-architectures-software-developer-vol-2a-manual.pdf), chapter 2 and the ADD, AND, CALL, CMP and Jcc entries, supplies encoding and ordinary flag-effect reference points. The analysis tracks definitions rather than concrete arithmetic flag values.

[Intel SDM Volume 2B](https://cdrdv2-public.intel.com/782151/253667-sdm-vol-2b.pdf), the SAL/SAR/SHL/SHR, SETcc, SUB, TEST and UD2 entries, supplies the conditional shift and consumer reference points. The tool treats the callee conservatively beyond the intrinsic CALL instruction semantics.

## Preservation

`original-execution.json` binds the exact new invocation, original terminal, stdout, stderr and full report. `input-manifest.json` binds every input. Small source-AST and original-output readers are retained as text; none invokes the dataflow method or decoder. A successful JSON file alone is insufficient: the original exit, complete streams, unchanged postreads and absence of a failure marker also form part of acceptance.

The new dataflow tool ran once. The original fixed inputs and saved decoder result remain unchanged.
