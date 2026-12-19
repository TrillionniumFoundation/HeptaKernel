# Complete f31 flags: first saved-data observation

The original new-program terminal `1f6f02` completed with exit code 0. Its stdout is 1,207 bytes and stderr is empty. The complete original report is 640,771 bytes, Git blob `8adf9c0efeb26c48bf81fe9ed897e52623aa8753`, SHA-256 `fe4bf79e4a23f294e476eb010334f5c135e620382938cb708977be5e42c834ee`.

## Actual finite result

All 331 instruction records in complete f31 were structurally reachable in the conservative graph. All 21 CF/ZF read pairs were must-defined. Each read had one reaching writer, and a separate backwards kill/gen search returned exactly the same origin set as the forward fixed point. The complete per-instruction six-flag states, origin catalog, consumer records and conservative path witnesses are preserved in the report.

The analysis retained 343 complete edges: 333 normal internal edges, including the conditional normal CALL-return continuation; one callee edge that was not traversed; seven UD2 endpoints; and two RET endpoints. All seven shifts kept count-zero, count-one and count-2-through-63 alternatives. No branch feasibility or input-value filtering removed an edge.

At CALL 57738, every incoming arithmetic-flag origin is killed. The conditional return to 57743 has six separate `UNKNOWN_CALLEE_RETURN` origins. The result therefore does not inherit a flag-preservation claim from the intrinsic CALL opcode or the callee. Actual records show those same six unknown origins at the continuation. Later consumers are preceded by new defining instructions.

| Read offset | Flag | Unique writer |
| --- | --- | --- |
| 56936 | CF | 56932 |
| 56968 | CF | 56964 |
| 57024 | CF | 57020 |
| 57080 | CF | 57076 |
| 57184 | CF | 57180 |
| 57216 | CF | 57212 |
| 57271 | ZF | 57268 |
| 57301 | ZF | 57298 |
| 57331 | ZF | 57328 |
| 57361 | ZF | 57358 |
| 57391 | ZF | 57388 |
| 57470 | ZF | 57467 |
| 57791 | ZF | 57788 |
| 57814 | ZF | 57811 |
| 58116 | ZF | 58113 |
| 58139 | ZF | 58136 |
| 58396 | ZF | 58393 |
| 58426 | ZF | 58423 |
| 58474 | CF | 58470 |
| 58522 | CF | 58519 |
| 58601 | ZF | 58598 |

## Input and source binding

The program read five complete, fixed inputs: prefix report `9539d9afa5e2c395fa8d4f2f7863892bdcb3f520`, suffix report `56d4f79be95acf4f6a8b1be56f6cf7e5b6260ba8`, the current whole object `ee8035b0ebab314f02a2bfa7f262f80721dd24bd`, complete HIA module `d4de068775008199b30699cd89f756220d5b8f6a`, and the previous flags source `41b7c655912c0cc88f907cf143a74074ddc0520b` as data. No input source was imported or executed.

The 177 prior prefix records and 154 suffix records were joined into the exact [56698, 58697) interval. Every recorded instruction byte was checked against the fixed object's complete text slice. The complete 2,097-byte HIA f31 function and its identity in both saved stages were also bound. The two former prefix boundary edges were explicitly converted into internal complete-function edges.

The new program source is `0f14a20190671cabe1882dabf16267955e05b2fc`, 48,111 bytes, SHA-256 `13edaea7781c0ae03ec143f6bc1109b7eab0b1eceea5c7db736ac2890804d806`. Sixteen whole definitions retain the previous source bytes. Three algorithm definitions contain four recorded exact changes, principally adding unknown flag origins on normal callee return. Eight definitions implement the complete-function scope and evidence boundary. The source was frozen, parsed as an AST, completely reviewed by ROOT, then invoked once.

## Model and checks

The program uses finite may-reaching-origin sets. A merge is a union: an undefined or unknown predecessor cannot disappear because a different predecessor supplies a definition. A read is must-defined only if every retained origin is defined. The backwards search walks the CFG independently of the forward sets and obeys its own kill/gen traversal. These are two checks within one program, not two independently qualified ISA engines.

The independent flag table treats the exact `48 09 c8` OR form as clearing CF/OF, defining PF/ZF/SF and leaving AF undefined. A 64-bit CL shift retains the count-zero incoming origins; nonzero shifts define CF/PF/ZF/SF and leave AF undefined; OF has its one-count definition and remains undefined for counts 2 through 63. The opcode form and 64-bit count-mask premise are checked against the saved raw records.

Five finite abstract-data controls completed: shift alternatives, killing all six incoming flags across a conditional normal return, retaining an unknown origin at a merge, OR's flag classes, and RET termination. They are origin-set checks, not target CPU tests.

## Custody and limits

The source and all five complete inputs were read again after the analysis. Fresh output files were written as mode 0600 and read back. A saved-output reader subsequently rechecked every complete input, the report/summary identities, all 21 consumer origin records, and the explicit six-unknown normal-return state. The original report was transported in four bounded reads, saved in Git, and read back in full without JSON-number reserialization.

The original initial and terminal records refer to the same already-completed tool result; they do not represent two program invocations. Full stdout and stderr remain separate leaves and are also bound by the execution record. Source-phase recipe and relation files retain their historical zero-run statements. Before-dispatch interruptions created no process; no flags-program failure was hidden or overwritten.

The model requires entry at the declared f31 start, the fixed instruction stream, normal completion of nonterminal modeled instructions, and no external or asynchronous flag mutation or jump into an intermediate instruction. If the callee returns normally, its flags are treated as arbitrary. This result does not establish callee completion, correct return addresses, memory validity or aliases, HIA values, feasible input paths, full caller semantics, IRQ/concurrency behavior or kernel correctness. RET and UD2 terminate the modeled flow; their actual platform outcomes are not proven.

The original prefix and suffix producer terminals are separately retained provenance. This new program pins their reports but does not rerun or independently revalidate those producer executions. No decoder, old flags program, project test, compiler, loader, target CPU/emulator or guest was invoked.

A success-shaped output file alone is insufficient. The original exit-zero terminal, full streams, complete report identity and absence of an authoritative failure marker must accompany it. ROOT remains the only Git ref writer. This packet adds a finite flags property and does not increase kernel or Linux functionality counts.
