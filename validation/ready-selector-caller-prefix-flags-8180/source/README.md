# Caller-prefix CF/ZF reaching-definition checker — frozen source

This packet freezes `tools/check_ready_caller_prefix_flags.py` for review. The checker has **not been invoked**. A new read-only preparation command verified its complete source hashes and parsed its AST; terminal `2cc8b4` exited 0 and reports zero checker/target invocations. No result of the new flag analysis is claimed here.

The 37,224-byte source is Git blob `41b7c655912c0cc88f907cf143a74074ddc0520b`, SHA256 `237aac7e1d1a225922587bd060f49afe319254229069e1c91a3cebed3d013096`. Its one external input is the complete 2,384,272-byte decoder report `9539d9afa5e2c395fa8d4f2f7863892bdcb3f520`. The input is read as exact-integer JSON, with duplicate keys, floating-point tokens and non-finite constants rejected.

## Intended scope

The fixed report covers f12 [22013,23664), f10 [25073,27052), and f31 [56698,57743): 760 instructions and 4,675 bytes. Its saved inventory contains 43 flag-consumer sites and 46 CF/ZF reads. These are input counts, not a completed run of this checker.

The new analysis constructs separate graphs for the three prefixes. Direct-control displacements are independently checked against the raw fields; no instruction decoder program is invoked. All graph edges are compared with the complete saved graph. Internal branch alternatives are retained without evaluating flag values or predicates. The 12 range exits, three callee edges, and nine UD2 terminals are explicit endpoints. In particular, no returning-callee flags or outside-range reentry is propagated.

Each prefix begins with six distinct unknown flag origins. A finite forward worklist propagates may-reaching-origin sets. Joins keep the union from every internal predecessor. A consumer is must-defined only when every possible retained origin is classified defined. A separate backwards CFG kill/gen search must recover the same complete origin set for every reachable CF/ZF read. Each origin also gets a conservative graph-path witness; this is not a feasible CPU trace or an evaluation of a source program.

The result is designed to retain every instruction's incoming/outgoing flag state, the origin catalog, all edges and boundaries, each read-site/flag pair, predecessor origins, forward/backward agreement, witness paths, and the source/input whole-postread results. Structurally unreachable sites are explicitly labeled; they are not represented as executed or tested.

## Shift and undefined-state policy

The fixed shift forms have a 64-bit operand and an effective count of CL & 63. Count zero retains all prior origins. Count one defines CF/PF/ZF/SF/OF and leaves AF undefined. Counts 2..63 define CF/PF/ZF/SF while AF and OF remain undefined. The checker retains all three alternatives without a guard or value analysis. For these forms, a nonzero effective count is always below operand width. Logical operations likewise retain their undefined AF state in the catalog.

The rule table was cross-checked against Intel's manufacturer-published [shift reference preview](https://intel.github.io/SDM/instruction/SAL-SAR-SHL-SHR.html) and its [software developer manual reference](https://cdrdv2-public.intel.com/789581/325383-sdm-vol-2abcd.pdf). The preview is supporting documentation, not a runtime input or an executed semantic engine. The direct PDF retrieval was unavailable through the web tool; no claim of a full manual download is made.

Intrinsic CALL flag preservation is not used as a callee summary. CALL has no outgoing in-range analysis state, and its hypothetical post-return flags are marked unknown outside the range. UD2 similarly has no normal continuation.

Three small abstract-data controls are included for the future first run: preservation of unknown/undefined alternatives at shifts, retention of an unknown predecessor at a join, and stopping propagation at CALL. They do not execute instruction bytes.

## Input/output and review gate

`input-output-contract.json` fixes all identities, the proposed fresh-directory invocation, bounds and outcomes. The checker requires CPython/Linux with `-I -S -B`, uses whole bounded reads with stable-file checks, and never imports project code, invokes a compiler, loads an object, or calls a target/guest.

Output files use exclusive 0600 creation in a fresh 0700 directory. Each output is bounded to 8 MiB and fully read back. The complete input report and checker source are read again before the result is written.

- Exit 0: all reachable CF/ZF reads are must-defined, subject to the documented normal-instruction model.
- Exit 2: a complete HOLD report records an unknown or undefined reaching origin; it is not a pass.
- Exit 1: an admission, framing, internal, or retention error; a separate failure marker is attempted. A result file cannot override that failure.

A pass requires the original zero terminal, complete stdout/report identity agreement, empty complete stderr, no failure marker, and whole postread equality. A transport failure must be resolved by reading saved outputs, not rerunning the producer.

ROOT and L received the complete frozen source for review. No first checker invocation is authorized by this source packet alone. The runtime cache was replaced after the source had already been stored and read back in Git; the source was recovered from that immutable blob and its hashes/AST checked without invoking it.

## Limits and coordination

The result, when actually produced, can support a must-defined flag-origin property under normal modeled control flow. It does not determine flag values, branch truth or feasibility, HIA value equivalence, memory validity, interrupt/exception behavior, full caller behavior, or kernel runtime correctness. An asynchronous flag change, outside-range jump into the middle of a prefix, callee return, or faulting instruction is outside the modeled flow.

R confirmed that its separate entry-to-CALL HIA relation proof computes condition expressions and writer addresses but has no independent reaching-definition result. The two checks are complementary. No old flags tool, decoder, project test, compiler, target, or guest is invoked or replayed by this work. ROOT remains the only Git ref writer.
