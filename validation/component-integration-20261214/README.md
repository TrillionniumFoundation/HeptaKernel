# Qualified component integration on main

This integration starts from `2168e4edc2ca18996fa6df74a344779cea0af09b`.
The most recent executed main source is `cc58073ab279f8ad483cfa2938867a76d5f2f04d`:
its complete 71-target runtime matrix and following 9,762-call positional gate passed.
The [original CI evidence](../runtime87-main-cc58073-20261214/README.md) binds
87 native objects, 406 source inputs, the complete 2,428,000-byte image and
65,056/65,536 boot-stack bytes. The separate metadata snapshot lists 44 successful
workflows; metadata is not a replacement for the complete runtime receipt.

## Changes and source identity

[Inventory](inventory.json) lists every adopted blob, qualified source and
explicit delta. [Source closure](source-closure.json) compares all captured
project input paths with this staged tree. Selector 9/9, kernel-buffer 23/23,
arch-prctl reference 16/16 and process-wait reference 6/6 inputs match.
Exec-image preserves 180/181 and terminal/wait preserves 166/167. Both use the
new stack checker, the only existing production source changed here.
All other existing production sources and every production compiler lock remain
byte-identical to the base. README and implementation-status indexes are updated.

The checker admits only three exact compiler-emitted scalar normalization forms:
`movsx rax,al`, `movsx rax,ax`, and `movsxd rax,eax`, with their exact bytes.
The static fixture accepts those three and rejects five SP/BP/R12, memory-source
or other-register forms. It executes no decoded subject instructions.
All existing stack/frame/register/CFG/call-alignment checks and budgets remain.
The prior exec-image and terminal/wait executions used the earlier checker;
this integration requires its own main validation and does not relabel them.

## Preserved qualification boundaries

- Kernel segments: four identical native generations, 128 selector calls,
  256 independent oracle calls, 35 preserved old objects and 20 source refusals.
  This does not read bases or change selectors.
- Kernel-buffer: four identical 912,902-byte native generations; 27 ordinary
  subjects and 745 calls; 37 preserved old objects, seven source refusals,
  66 captured source inputs and 628 read-back artifact files. The complete
  665-member local archive is committed, including the native compilers and
  all original subject evidence. This is export-only contract7, not a new
  ordinary gate or mixed-profile authorization. The earlier profile document
  remains an explicitly historical draft input; the qualified experiment and
  qualified document describe this observed source.
- Exec-image: 3,336 ordinary entries through seven objects, 16 ABI records and
  ten relocations at unchanged capacity24. Its private image plan has no live
  process replacement or default syscall ownership.
- Terminal/wait: 5,678 ordinary entries: 5,614 campaign, 32 original witness,
  and 32 independently compiled normal-return control calls. Four exports in
  one object preserve complete roots. There are no actual task terminations,
  scheduler operations or default wait4 calls in this qualification.
- Linux TLS and process-wait reference archives remain independent Linux
  observations. They do not provide a HeptaKernel syscall implementation.

The [failed runtime98 source](../runtime98-ecda-failure-20261214/README.md)
remains failed: 41 targets passed, one failed on an obsolete assembly-symbol
reference, and 55 have no completion observation. The separate repair at
`714ab7997fd5f64596843139509744251c3f663d` was still running when this
inventory was prepared. Neither candidate replaces the qualified main runtime.
The later TLS hardware snapshot draft and Linux/wait HIA comparison are not
adopted by this commit.

Full Linux acceptance remains **HOLD**. The 17 whole-system gates, 422 x86
syscall obligations and 347 source-family obligations all remain pending.
No completion percentage or whole-system acceptance is inferred from component
calls, source counts, preserved objects or GitHub workflow metadata.
