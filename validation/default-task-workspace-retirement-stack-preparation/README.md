# Retirement stack preparation: source evidence, no production patch

The fixed mapping object was reported by the root reviewer with complete export bound **C = 20,360**. The unchanged policy `3 * (8 + C) + 4096 <= 65536` permits at most **20,472**, leaving **112** bytes of C. The fixed ordinary compiler allocates at least **608** bytes for every ordinary internal function. One additional caller frame is therefore already too large if that complete mapping object remains unchanged.

This is a conditional source deduction using the parent-reported mapping measurement. It is **not a measured retirement failure**, and no new retirement stack success is claimed. The complete fourteen-export retirement result and actual function-frame map remain required before changing production.

## Exact source and toolchain evidence

The reviewed retirement source is the unchanged 31,363-byte source at `3898ab91cedf022729c9b42bac15fae7baeb63d6`, SHA-256 `5b95fc8ff2612325bb38ef5326920eda65f053fe6c15287d0b398383aa8d0c1b`. Its full mapping prerequisite source remains the original 28,913-byte source at `3cf4f7b70edb5d968dd970d9d96b7818fbca0718`, SHA-256 `26f81c9e464e4739b05dd2f599c7661cd70247e55a2f865e6fde39bee3e4b476`.

The primary compiler source is Hepta `f33d8da316de8fdf27b504371f1a5310997ff548:tools/generate_hia_selfhost.py`. Complete frame/prologue/definition/import-wrapper fragments, all four complete overlay source factories, their original file identities and the fixed disjoint compiler lock are retained in `compiler-frame-evidence.json`. They show the bounded nonwrapping expression `(max_SSA_index+2)*16+576`, the emitted allocation, normal E8 calls, and a self-tail case restricted to the same function that retains its frame. No external frameless/tail-call escape is available under this contract.

`critical-functions.json` retains fourteen complete function bodies, identities, call lists and loan-end order for the three retirement entries, their admissions, both mapping entries and both paging-call wrappers.

## Unapplied minimal option and its limit

`unapplied-options.json` gives exact forward and inverse text recipes for moving each retirement public's complete length/shape/header prefix into an earlier returning private helper. All original suffix instructions beginning with `wr_mapping` remain byte-identical; the entire mapping borrow/call/loan-end sequence remains in its original single helper. This removes three or four local definitions from each public body at the deep import, but the actual emitted saving is deliberately not predicted. The added prefix helper's own complete graph must also be measured.

That option cannot, by itself, overcome the 608-byte lower bound over a mapping callee with only 112 bytes of headroom. Other possible inlining points are described with their exact import-site/inventory consequences and their need for explicit dependency identity changes. No such source change is applied here. The original paging, owner, E820 and reservation whole objects, all provider checks and all fixed budgets remain intact.

## Prerequisite receipt correction remains separate

The old mapping build's actual 28 compiles, 6 gates and 11 stack results remain associated with their original evidence. Its later JSON readback refused because three returned derivation records contained tuple pairs that deserialize as lists. The parent corrected only that returned metadata expression and supplied exact builder blob `0fdb7e3e7c2eb048c3c042de01cde6b32c34c8f0`. Retirement dependency refresh `545eeaa05413b95ba55ffcb70cd0a9d53fdf6763` pins that full builder; all thirty retirement builder function bodies and the workflow remain unchanged. This note does not turn the old persisted verification into a success or guess the corrected rerun outcome.

## Work performed

Only hosted JavaScript text extraction, arithmetic, UTF-8/SHA/Git-blob identity checks and Git object preservation were performed. There were zero Python, AST, shell, compiler, subject, model or guest executions and no ref changes. This child contains validation evidence only. No HIA, ABI, provider, builder, workflow or fixed stack policy is modified.
