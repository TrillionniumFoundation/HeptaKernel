# Exact kernel-compiler source reconstruction

This source package provides a data-only constructor for the historical HIA kernel-compiler source. One completed run is preserved separately in [actual-01/READY.json](actual-01/READY.json). This directory records the constructor, the complete provenance of its selected definitions, its authoring checks, and the fixed invocation recipe.

## What the constructor does

The input is exactly 22 whole source files from `TrillionniumFoundation/Hepta` at commit `25c165ba7c80e3e1124acd4efb083c637fbb275a`. Their 377,776 bytes, SHA-256 values, Git blob identities, and relative paths are fixed in the constructor's `PINNED_FILES` literal. Complete originals and the input inventory are retained in the earlier custody packet, whose READY is `54848e505ab4898fd4e68d808095aba10db53a6d`.

The constructor reads source text and outer AST/literal data. It uses explicit pure data algorithms copied from 54 selected definitions, including a new local `DataCode` class with 22 methods. It does not import the old project modules, instantiate the old `Code`, call its `__new__`, execute old bootstrap or test entry points, invoke a compiler executable, load generated instructions, or enter a guest. Instruction fragments and relocation records remain inert byte data.

`source-definition-relations.json` binds each selected definition to its complete original source and records the exact source relationship. The pure renderer is the selected internal document renderer, without the old verifier/public-renderer wrapper. Accordingly, `construction-document.json` is construction data; this package does not label it a `VerifiedProgram`.

Before deriving an input for the current compiler, the constructor requires the entire reconstructed historical source to have SHA-256 `42f8cccca8b084f42b40a30c3db19df1ffca069295d04666c5290f752e4a9715`, length 570,742 bytes, and shape 133 functions / 1,847 blocks / 9,560 operations. It then changes only the first line:

```text
hia-asm.v1 hepta.hia.program.v8 selfhost
hia-asm.v1 hepta.hia.link-compiler.v1 selfhost_exec
```

The complete suffix after the first LF is unchanged. The derived source is 570,753 bytes, SHA-256 `b6dff397065cd77b8bcf7c517e4a10355ccc4fa63931cca1c4d13b8bbcb5201f`.

## Why the separate header exists

The current ordinary compiler's full source is frozen in the custody packet. Its ordinary v8 profile has capacities of 128 functions, 1,536 blocks, and 8,192 operations, below the reconstructed compiler's shape. Its explicit `link-compiler` / `selfhost_exec` branch permits 192 functions, 2,048 blocks, 10,000 operations, and 16,000 relocation records, with no exports or allocation effects. The complete selected `compile` function is blob `aab347447ec4838b8e5e28b9d78921ee92d1e5de`, derived from full authoring source `834634b9b6b07982aac32a084620ca3c4ba36b6b`.

This is a separate compiler input. The actual ready-claim kernel module keeps its original kernel profile; this constructor does not change that module's header or claim that an ordinary profile accepts kernel operations.

## Controls and handoff

The process requires Linux CPython with `-I -S -B`, optimization level zero, fixed complete input identities, and a fresh output directory. It uses finite wall, CPU, address-space, file-size, open-file and total-output budgets. Outputs are regular data files written with mode 0600 and read back. The constructor also checks source/input identities again.

A valid handoff requires the successful original process terminal, full stdout and stderr, all output identities, the complete receipt, and absence of `construction-failure.json`. Absence of a failure marker by itself proves nothing: a hard stop can prevent a receipt or marker from being written.

The invocation recipe is in `execution-recipe.json`. Its original execution is already complete and retained; reviewers should inspect the saved bytes instead of rerunning producers.

## Authoring evidence and independent review

The source assembly method, its two control-text inputs, and its original terminal are retained under `source-assembly/`. This authoring step assembled the new Python file; it did not execute the constructor. A subsequent syntax/symbol inspection found no unresolved global references; its original terminal is also retained.

Independent source review READY `92a1c7a5fd72d841bfa0226f415d4b8769540164` verified all 22 whole inputs, the 54 definition relationships, and all 22 raw method source segments. The peer performed AST/text checks only, with zero constructor, compiler, native, or guest executions.

## Qualification boundary

The successful actual reconstruction establishes complete source-byte equality with the historical SHA and a first-line-only derivative. It does not recover an old artifact archive or its custody history. It does not independently recover the historical `970a…` binary, prove a compiler executable correct, establish kernel-module execution, or qualify scheduler behavior. Any subsequent new compiler build and object-only kernel-module compilation is a separate experiment with its own original records.

Old stopped ordinary32 loader, owner, native, guest, and unknown workflows remain outside this package.
