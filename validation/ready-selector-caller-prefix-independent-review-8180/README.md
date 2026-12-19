# Independent review of the three caller prefixes

The complete source review found no blocking issue in the fixed prefix relation checker `413f5f0252b0c37bcb11cb40bba01771b78c9689` and its whole-input observer `257360a45081ab54ce749e6f8efa9298fe1f77ab`. This review also covers the new framing and boundary logic of decoder `e50502bd71132f7e8d4d973bb912dc99105fb20c`, with its 19 inherited definitions checked against the previously reviewed decoder source. The immutable source review records describe the reasoning and the limits.

The author's saved 7,703,042-byte result is `21563850f32bf3bbdbd48a79600ffd236bc3a2af`, SHA256 `feb1a215d78a3763f034d4bc5fb975accf6aa5716aca9234f368460705aabdf2`. A separate new saved-data audit in this packet completed once with original terminal `12e158`, exit 0 and empty stderr. It read complete fixed files and JSON; it did not import or invoke either author's proof or decoder.

## What was checked

The source review follows the complete pipeline: exact integer parsing, typed HIA operations, normalized Boolean values, raw instruction transfer, checked-count shifts, local path matching, complete parallel argument copies, and acyclic substitution from each entry to each explicit boundary. Every block preserves the frame/control invariant. CALL stops at its pre-state; it does not transfer callee or control-stack effects.

The independent saved-data audit compared all 30 local source/machine path signatures, including 273 ordered assignment values and 73 outgoing edge or CALL values. It checked the saved instruction partitions, all 781 CFG edges, 118 path-specific flag reads, complete route/binding records, all 16 retained entry terminal paths and the three selector CALL interfaces. All six directly pinned audit inputs were read again in full. The author's ten whole-input postread receipts remain separately identified.

| Caller | Instructions | Selected source blocks | Retained entry terminals | Selector CALL |
| --- | ---: | ---: | ---: | ---: |
| f12 | 274 | 4 | 6 | 23659 |
| f10 | 309 | 6 | 6 | 27047 |
| f31 | 177 | 2 | 4 | 57738 |

The original decoder result covers the three exact prefixes totaling 4,675 bytes. Its original invocation `86dba1` and complete report/stdout/stderr are bound separately. Source block hints alone did not establish value correspondence; that obligation is handled by the later complete relation checker.

## Traps and remaining assumptions

The source-domain review confirms all nine selected checked shifts. The f12 entry guard keeps its variable counts below 64. In standalone f31, `n=((packed>>32)&63)` is 0..63; `upper` traps exactly when n is zero because `(n-1) mod 2^64` then equals `18446744073709551615`. Its other five counts are admitted when reached. The separately established f32/f30/f14 source contract excludes n=0 only for that guarded upstream chain.

The symbolic relation deliberately retains some contradictory path formulas that its small normalizer does not simplify. Thus a saved trap terminal is not a claim that the trap is dynamically reachable. Only literal-false or exact predicate/complement paths are discarded. The complete source-domain derivation provides the additional algebra where needed.

The proof assumes valid typed entry vectors, immutable code, canonical accessible memory, normal completion of the actual probes and qword accesses, physical nonaliasing, and absence of asynchronous interference. External argument/result isolation includes the entire caller activation and read-only incoming return slot; composition with the helper additionally requires the complete child activation. CET shadow stack is excluded. These are premises, not observed hardware facts.

No caller suffix, callee execution in this method, CAS/IRQ behavior, concurrent scheduling, concrete memory mapping, historical native test or whole-kernel qualification is established. The frozen earlier failures and stopped execution paths remain unchanged.

## Original records and review execution

`author-original-binding.json` identifies the original author source/result/terminal record and the precise custody checks. `independent-execution.json` preserves this reviewer's one new saved-data audit and its separate syntax check. The source and complete small output are retained here. Large original reports remain in the author's complete retained files and immutable archive; their Git identity is recomputed from all bytes and does not by itself assert a separately published raw blob. No compiler, target object, guest, old project method or author proof was run by this review, and no Git reference was changed.

An exec-store replacement occurred during note retention. Immutable Git sources and the new local audit survived; the transient earlier 64-value arithmetic observation was not replayed. Its limited retention is stated explicitly in `shift-domain-review.json`.
