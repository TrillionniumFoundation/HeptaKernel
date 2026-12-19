# Fixed caller prefixes: source values through the selector CALL interface

## Observed result

The first invocation of the new frozen checker completed successfully: initial tool record **5db266**, session **43285**, original completion **c35a3c**, exit **0**, complete stdout **364 bytes**, empty stderr. Neither checker nor observer was rerun. The result is **CONDITIONAL_FIXED_PREFIX_ENTRY_TO_CALL_REFINEMENT_PASS**.

The complete result has **7,703,042 bytes**, SHA-256 **feb1a215d78a3763f034d4bc5fb975accf6aa5716aca9234f368460705aabdf2**, Git content digest **21563850f32bf3bbdbd48a79600ffd236bc3a2af**. Its original bytes are preserved as archive member data-01/prefix-proof-result.json. The smaller result-summary file is explicitly a projection of that saved result.

The observation checks **760 instructions / 4,675 bytes**, **12 HIA blocks**, **89 source operations before CALL**, **30 local path pairs**, and **273 path-specific assignment comparisons**. All **781** raw control-flow edges are accounted for: 757 within a prefix, 9 outgoing source-block interfaces, 9 architectural trap boundaries, 3 selector interfaces, and 3 unfollowed normal-return continuations. It records 118 path-specific flag reads at 43 distinct consumer instructions, covering 46 distinct instruction/flag pairs.

The result concerns three fixed prefixes of complete stack-dispatch HIA source **d4de068775008199b30699cd89f756220d5b8f6a** and complete object **ee8035b0ebab314f02a2bfa7f262f80721dd24bd**. It is neither a complete caller proof nor a whole-kernel qualification.

| Function | Exact text interval | Instructions | Source blocks | CALL text offset |
| --- | --- | ---: | --- | ---: |
| f12 | [22013, 23664) | 274 | start, decode, check, choose | 23659 |
| f10 | [25073, 27052) | 309 | start, topology, idlemode, runningmode, checkblock, preempt | 27047 |
| f31 | [56698, 57743) | 177 | start, choose | 57738 |

Each final E8 encodes target text offset **70373**, the fixed f38 entry. The relation stops **before the CALL executes**. It checks the encoded target, future normal-return continuation and pre-CALL ABI values; it does not transfer CALL stack effects or execute, emulate, or symbolically step the callee in this method.

## What the correspondence establishes

The parser reads each complete selected HIA function, including its declaration and the later blocks needed to determine the complete SSA-slot inventory. It treats later operations as source data. Only the listed prefix blocks are given a semantic relation.

A checked prologue copies each internal argument-vector qword into its actual frame slot. Every source block then starts from arbitrary typed values for that block's parameters. A separate machine transfer constructs symbolic bit-vector expressions from the fixed decoded operands. The method compares every assignment, checked-shift predicate, branch condition and outgoing parameter value. The actual two-phase scratch copies are covered by the instruction traces; all SSA, scratch, result-temporary and saved-control cells are checked for nonoverlap.

The block interfaces compose by a finite induction over the prefix CFG. At each edge the same typed substitution is applied to already-equal source and machine expressions. Only literal false predicates or exact predicate/complement contradictions are discarded. The method does not decide feasibility of every remaining symbolic condition.

With lo32(x) = x & 0xffffffff, the resulting values at each reached CALL are:

| Source call | First u64 argument | Second u64 argument | Third u64 argument |
| --- | --- | --- | --- |
| f12.choose | lo32(entry.before) | entry.count | entry.current |
| f10.preempt | lo32(entry.before) | entry.count - 1, modulo 2^64 | entry.current |
| f31.choose | lo32(entry.before) | (entry.packed >> 32) & 63 | ((entry.packed >> 32) >> 6) & 31 |

For every row, the complete saved result contains the entry-dependent path predicates, the route through HIA blocks, the typed substitutions, and the equal machine-frame argument expressions. These are conditional statements about a reached boundary, not assertions that all inputs reach it.

The f12/f10/f31 RBP-relative scratch bases are -2224, -1808 and -1584; their result-temporary cells are -1712, -1296 and -1072. RDI points to the scratch base; RSI points to the result temporary; RSP equals the scratch base. Three qword arguments occupy offsets 0, 16 and 32 in that vector. They contain 24 payload bytes in a 40-byte hull; intervening padding is not claimed initialized or read.

## Traps, flags, and explicit boundaries

All nine encoded UD2 sites are paired with the corresponding HIA checked-shift failure. The saved proof retains trap boundaries; it does not use final CALL reachability to erase earlier exits. Composing the blocks removes five immediately false constant-shift paths, while remaining symbolic trap predicates are retained conservatively. Separate source range reasoning may exclude more paths but is not silently imported into this result.

In particular, f31's local typed entry permits n = 0, so n - 1 wraps to U64_MAX before a checked shift. Its separate upstream guard is not an entry assumption here. Also, f10 can pass ready bits above its computed realn to the selector, which may legitimately yield 65; this package does not claim all CALL arguments satisfy the helper's valid-count/bitmap domain.

The 32-bit GPR write rule, byte SETcc followed by MOVZX, unsigned CMP conditions, and full-width checked-shift guards are explicit in the transfer rules. Hardware CL masking is related to the full source count only on the count < 64 branch. Shift flags are conservatively forgotten until a later modeled writer; a flag read without a defined expression and writer is rejected. The full result records every read and its precise writer. Independent whole-prefix flags-origin analysis can be joined as a separate result.

The nine outgoing source-block edges preserve their declared target addresses and parameter cells. The code after those addresses remains outside the proof. Three normal-return-continuation edges are recorded but not traversed.

## Frozen tools and custody

The checker is **413f5f0252b0c37bcb11cb40bba01771b78c9689** (51,189 bytes). It exports only proveCallerPrefixes and parseLosslessIntegerJSON and performs no filesystem or target operation. Its source includes the reviewed expression/ISA projection from helper checker d97d78b9836e50188774209b9b6ef3957c18847e and the complete-function/source-slot parser from 4bcef4112950ee5d94c5228655cdf70ff314e0e7. Those older modules are not imported or invoked; the new complete source was separately read by ROOT and an independent reviewer.

The observer is **257360a45081ab54ce749e6f8efa9298fe1f77ab** (12,778 bytes). It binds all nine fixed inputs plus its own complete source, captures the new checker bytes into a data-URL module, and compares every decoded prefix byte with the fixed object. It joins all 781 edges with the original decode report and rereads every input before recording success.

The original decoder report **9539d9afa5e2c395fa8d4f2f7863892bdcb3f520** is parsed with lossless integer handling. The observer also binds decoder source e50502bd71132f7e8d4d973bb912dc99105fb20c, original execution record 6edb18d1d22be6c58f84b9bb83906a0b42f92b8f, original **86dba1 exit 0**, the complete 1,202-byte stdout and empty stderr. A report's self-declared success is insufficient.

The new invocation used an empty inherited environment except PATH and LC_ALL, the absolute Node executable, a 384 MiB V8 old-space limit, and an external 60-second timeout with a five-second termination reserve. The original observer elapsed counter was 993,934,197 ns. Both new sources passed Node syntax checks before this one data invocation. Original source checks, input-copy preparation, initial session and terminal are retained in original-execution.json.

Three finite synthetic metadata controls were refused: reading the wrong f12 CALL argument slot, inverting f31's boolean equality, and replacing the unsigned checked-shift guard with equality. These are normalized-record controls, not modified executable objects.

After the successful invocation, the functions orchestration runtime was replaced during preservation. The original filesystem data remained intact. A new standard-library custody method read those saved files and archived them without re-invoking the checker, decoder, compiler or target.

The custody archive contains **19 complete originals / 10,489,510 member bytes**. The gzip has **355,983 bytes**, SHA-256 **b61e0c2617d6ee81c9bf956dc33ec2deffcc78765a72e46e2101fe2f3cb97281**, Git content digest **353a45c0b759dad5ef20d87156f7414094707c01**. Five ordered base64 parts retain it in Git. The method independently reparsed every tar header/member, checked all member bytes and padding, reread all originals, and verified the saved base64 round trip. Original file modes are recorded separately; archive members use 0600 data permissions.

No original output was overwritten. The complete result can be recovered from the archive and verified against its 7,703,042-byte whole identity; no proof method needs to be run to inspect it. Content-digest fields for binary or archived members identify bytes and are not assertions that a separate raw Git blob has been installed.

## Required physical and machine premises

The model is x86-64 long mode, 64-bit addressing and little-endian qword memory, with one immutable code mapping and a uniform nonwrapping code bias. All instruction fetches, stack-probe reads, argument reads and frame writes must complete normally with the required canonical mapped addresses, permissions and lifetime.

The external argument cells and result region must be physically disjoint from code and the entire caller activation/control range [-F,16), including saved BP and the read-only incoming return slot. If the helper relation is later composed, this extends to the entire transitive range [-F-2208,16). The corresponding complete ranges are [-4432,16), [-4016,16) and [-3792,16) for f12, f10 and f31. The child interval is not inferred from an absent parent write.

Within each symbolic region, qword offsets are multiples of eight, so unequal cells do not partially overlap. Region bases need not themselves be aligned if accesses complete normally; cross-region physical aliases remain excluded by the explicit premise. Argument-vector padding is outside the payload claims.

The invocation has no interfering interrupt, signal, concurrency, reentrancy or interior entry from excluded code. CET shadow-stack behavior is outside the model and must be disabled for the stated normal-call composition. The caller probe and, if the helper contracts are composed, both helper probes require normal readable stack memory. None of those physical facts was observed by this data-only run.

## Qualification boundary and next source work

This package closes the fixed prefix value-transfer gap under the stated premises: the actual pre-CALL parameter cells now have the corresponding entry-derived HIA values. It does not establish the later caller's compare/return, atomic CAS, IRQ, rollback or ownership behavior. It does not run the selector or a guest and does not claim native or whole-kernel qualification.

The pure f31 suffix [57743,58697), 154 instructions / 954 bytes, remains a separate candidate for a complete-function relation. That work must independently decode the suffix, model boolean OR and the two return paths, and explicitly compose the already-qualified f38/f39 relation and callsite ABI. The current report and original invocation remain frozen.

The semantic projection follows the Intel Software Developer's Manual's instruction and register-width rules; the implementation's exact equations, forgotten flags and memory assumptions are visible in the checker. Primary references: [Intel SDM index](https://www.intel.com/content/www/us/en/developer/articles/technical/intel-sdm.html), [32-bit GPR writes, Volume 1 section 3.4.1.1](https://cdrdv2-public.intel.com/835781/325462-sdm-vol-1-2abcd-3abcd-4.pdf#page=77), and [SHL/SHR behavior and flags, Volume 2](https://cdrdv2-public.intel.com/671110/325383-sdm-vol-2abcd.pdf#page=1336). These references inform the declared ISA projection; manual citations do not independently prove the checker.
