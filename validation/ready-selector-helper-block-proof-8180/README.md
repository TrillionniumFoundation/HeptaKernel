# Fixed ready-helper machine block correspondence

## Result and scope

The latest finite data observation completed with CONDITIONAL_FIXED_FRAGMENT_BLOCK_REFINEMENT_PASS. Its original process terminal is 16cc19, exit 0. The complete result is [actual-02/proof-result.json](actual-02/proof-result.json): 1,449,511 bytes, Git blob 3936f807a7b4217057fb47cd8006eef3a29215f6. Both complete stdout and the empty stderr are retained.

This is a conditional static relation between the exact HIA definitions f38/f39 and the exact 1,998 machine-code bytes in one saved stack-dispatch object. The checker accounts for 328 instructions, 13 HIA blocks and 339 instruction control-flow edges. It checks the symbolic values of every source assignment, every outgoing block argument, all parallel-copy moves and all returns. It does not enter either function, load the object, simulate concrete CPU inputs, invoke a compiler or run an older project method.

The latest checked source is d97d78b9836e50188774209b9b6ef3957c18847e (51,446 bytes); the fixed data observer is 0817112bbe58f414c63e306022aaa8bb86254ea9 (7,871 bytes). These are the top-level module and observer in this directory. The earlier e3cbdf0/450624 invocation and its original b708c7d result remain separately stored in actual-01. No terminal or output was transferred from one source version to another.

The result is limited to the two private helpers and the premises below. It does not establish a running caller's memory authority, the correctness of its CAS/IRQ or rollback logic, an entire kernel path, a general compiler theorem or qualification of other objects that happen to contain the same bytes.

## Exact inputs

[inputs/manifest.json](inputs/manifest.json) records whole-file byte counts, SHA-256 and Git identities. The complete HIA source and original decoder report are retained unchanged. The entire object is retained as base64, with a separately recorded identity for its decoded bytes.

| Input | Complete identity |
| --- | --- |
| HIA source, 85,613 bytes | d4de068775008199b30699cd89f756220d5b8f6a |
| ELF object, 73,120 bytes | ee8035b0ebab314f02a2bfa7f262f80721dd24bd |
| Original byte-decoder report, 788,972 bytes | fb1b5a91459a89ff393b1f25ea70b4e4550a2e6a |
| Complete text section, 72,470 bytes at file offset 64 | 3bf25e67735e57fbac127926dce096fd47d888be |
| Entire helper fragment, 1,998 bytes | 9dd92c21f4cf0c11ec2b83274b4789dd39b533d6 |

The observer compares every decoded raw instruction byte with that complete object interval. It does not accept the report's self-declared object/source hashes as a substitute for independently reading and hashing both whole inputs. The original decoder's decimal integers are parsed losslessly: its modulo-2^64 representation of a negative branch displacement is never rounded through a JavaScript Number.

All five inputs, including the observer and checker, are read as complete regular files through non-symlink paths. Whole bytes, SHA-256, Git hash and integer file-state receipts are checked again after the relation. The checker is imported from the already captured new module bytes. No old project module or decoder implementation is imported.

## Complete instruction and block coverage

Offsets below are relative to the object's text section; all intervals are half-open.

| Function or HIA block | Interval | Instructions |
| --- | ---: | ---: |
| f38 prologue | 70373–70437 | 11 |
| f38 start | 70437–70727 | 49 |
| f38 width | 70727–70940 | 33 |
| f38 checkbits | 70940–71101 | 28 |
| f38 begin | 71101–71230 | 21 |
| f38 after_cursor | 71230–71387 | 25 |
| f38 tail | 71387–71654 | 44 |
| f38 choose | 71654–71844 | 30 |
| f38 idle | 71844–71884 | 7 |
| f38 invalid | 71884–71924 | 7 |
| f39 prologue | 71924–71960 | 7 |
| f39 start | 71960–72038 | 11 |
| f39 scan | 72038–72195 | 25 |
| f39 advance | 72195–72348 | 25 |
| f39 result | 72348–72371 | 5 |

The f38 total is 255 instructions; f39 is 73. Each instruction belongs to one prologue or one source block. The reported 339 edges include both branches of conditionals, the internal callee target, the call's normal-return continuation, and every RET or UD2 terminal. The data report preserves the complete edge list and complete path traces, not just these totals.

For each HIA block the checker begins with symbolic values for its typed parameters and only the preserved frame/control invariants. It derives source expressions independently from the actual block statements. It transfers the decoded register and qword-memory operations, then compares the complete assignment sequence and each outgoing parameter vector or returned value.

A destination block is not allowed to silently repair a corrupted state. Before every block transition, the method verifies RBP/RSP, saved output pointer, saved BP and incoming return cell, and rejects any result write on a non-return path. Uninitialized frame reads are refused. The source block's future behavior can therefore depend only on its verified arguments and the preserved invariants, rather than on discarded state from the preceding block.

Parallel block arguments are checked through their actual scratch writes and subsequent slot copies. The loop backedge's word and u32 count are separate expressions; treating the copy sequence as an unexplained template is not sufficient for acceptance.

## Integer widths, flags and calls

The explicit projection is documented in [isa-semantics.json](isa-semantics.json). Its architectural reference is the [Intel Software Developer Manuals](https://www.intel.com/content/www/us/en/developer/articles/technical/intel-sdm.html), specifically Volume 1 section 3.4.1.1 for GPR destination widths, and Volume 2's MOV/MOVZX, arithmetic, CMP/TEST, SETcc/Jcc, SHL/SHR, CALL, LEAVE and RET entries. The fixed register-width reference is linked [here](https://cdrdv2-public.intel.com/835781/325462-sdm-vol-1-2abcd-3abcd-4.pdf#page=77); the shift reference is [here](https://cdrdv2-public.intel.com/671110/325383-sdm-vol-2abcd.pdf#page=1336).

A 32-bit register write clears the upper 32 bits; a byte write preserves the rest of the register. Thus SETcc to AL and the following MOVZX into EAX have distinct effects. The f39 increment is a 64-bit ADD followed by the observed EAX-to-EAX write. The checker verifies that this sequence is exactly the source u32 wrapping addition. Its returned qword has a normalized u32 value, making f38's subsequent qword-copy widening cast valid.

CMP/TEST and the observed boolean operations have explicit CF/ZF expressions. Branch and SETcc conditions must equal their source predicates. The checker conservatively forgets flags after a shift; it does not pretend all shift flags are always defined, or that a zero shift overwrites them. Any later read requires a new modeled definition. The independent flags analysis is referenced in the input manifest; it does not replace this value-level predicate comparison.

Both variable shifts are REX.W operations using CL. Their normal path must prove the full unsigned count below 64, after which low8(count) & 63 equals that count. The source interval analysis propagates all-u64 entry domains over the acyclic f38 graph; both selector shift counts are bounded by 1 through 63 on their reachable paths. The f39 shift has the exact constant count one. All three UD2 checked-shift edges are covered structurally and excluded from typed function-entry execution by these arguments.

The f39 loop's complete block correspondence is checked first. Its structural recurrence is remaining = floor(input_word / 2^i), count = i modulo 2^32. A positive remaining word strictly decreases when shifted right by one, and a u64 word has at most 64 bits. Therefore it terminates within 64 advances, its result is in 0 through 64, and the reachable count cannot wrap. This is an explicit integer induction with checked structural premises, rather than input sampling or a general external theorem prover.

The single f38 call is then composed with that already checked f39 summary. The summary deliberately discards caller-saved registers and flags. Its argument and result locations, normal continuation, frame restoration and normalized u32 result are checked. The image-relative return offset is interpreted at the same code bias as all branches; an offset alone is not a concrete return address.

## Memory and execution premises

The static symbolic relation is conditional on the following concrete requirements:

- Exactly the fixed bytes execute in x86-64 long mode, with the decoded operand/address sizes, little-endian memory and a single immutable executable mapping at code_bias + text_offset, without address wrap.
- All instruction, argument, result, stack, probe and saved-control accesses are mapped, permitted, canonical, alive and complete normally. Both mov (%rsp),%rax probes are real reads, even before that stack qword has been initialized by the function.
- External argument qwords and the result qword are mutually disjoint and do not alias code or any byte of the complete activation/control ranges, including physical aliases through another virtual mapping.
- CET shadow stack is disabled. Normal near CALL/RET behavior is the modeled control mechanism; additional shadow-stack state is outside this proof.
- No interrupt, signal, reentry, concurrent mutation or other asynchronous interference occurs during the modeled functions.
- The original return address is valid. Only the result qword, restored RBP/RSP and normal control return are related; caller-saved registers and arithmetic flags are not promised preserved.

Within a symbolic region every qword offset is a multiple of eight. Consequently two modeled qword cells coincide or are disjoint; partial overlap is not silently discarded. This does not require the physical region base itself to be aligned, provided accesses complete normally. Cross-region isolation remains a concrete premise.

With B equal to f38's RBP, its local frame is [B−1376,B), saved BP [B,B+8), and incoming return cell [B+8,B+16). The internal CALL return is [B−1384,B−1376), the child's saved parent BP [B−1392,B−1384), and f39 locals [B−2192,B−1392). The complete transitive activation spans [B−2192,B+16). The standalone f39 activation is [its RBP−800,its RBP+16).

The internal argument is [B−1376,B−1368) and result [B−864,B−856). Relative to the child BP those are [16,24) and [528,536), outside its activation. They are intentional parent-local subranges. The complete activation set is distinct from the conservative may-write footprint: read-only incoming return cells still require protection against an aliased output store.

These are assumptions of the theorem. Neither the static result nor the retained object proves that a real caller satisfies them.

## Findings, versions and original executions

[original-executions.json](original-executions.json) retains the exact launcher commands, original tool records and all streams.

1. The first launcher returned 127 before Node started because its deliberately empty environment PATH omitted the actual Node location. The full 65-byte error is preserved; no proof or target ran.
2. Using the observed absolute Node path, the e3cbdf0 checker and 450624 observer completed with original terminal 2d796b, exit 0. Its complete 1,448,290-byte result remains in actual-01.
3. Review then identified a contract ambiguity: the may-write set omitted the read-only incoming return cell, while prose referred to that set for physical isolation. The corrected module explicitly distinguishes complete activation memory from may-write memory. The new d97d78b checker and 0817112 observer ran for the first time in the fresh data-02 directory and completed with original terminal 16cc19, exit 0. Its result is the latest evidence.

[contract-revision.json](contract-revision.json) records exact forward and inverse source changes. Only the activation metadata and physical-premise sentence changed in the checker. The wrapper changed its output directory and exact checker binding. Transfer, matching, induction, interval and negative-control logic stayed byte-for-byte unchanged. The earlier result and terminal were not modified.

Pre-execution source review also closed lossless large-immediate parsing, relative qword-cell separation and preservation of block-boundary control state. The final checker and observer were syntax-checked before their respective new invocations.

## Negative controls and limits

Each finite invocation independently rejects three synthetic normalized-instruction changes:

- Removing the u32 zero-extension write makes f39's complete block expression differ.
- Replacing the unsigned shift guard with equality fails to establish the required count bound.
- Reading the wrong loop-backedge scratch value breaks the complete outgoing parameter relation.

These controls are data mutations of the restricted normalized representation. They are not modified executable binaries, exploit tests or concrete CPU runs.

The trusted boundary includes this checker, its explicit ISA/algebra rules, the independently reviewed byte decoder, and the stated concrete premises. No claim is made that another implementation or external proof assistant mechanically verified those rules. The complete per-instruction evidence is available for independent review.

A separate full-source correspondence and source-level selector theorem may connect this exact helper to a canonical source function. Such a connection must be explicitly bound by its own identities; byte-substring occurrence in nine objects is insufficient to qualify their entries, callers or runtimes. This packet leaves those broader claims outside its result.
