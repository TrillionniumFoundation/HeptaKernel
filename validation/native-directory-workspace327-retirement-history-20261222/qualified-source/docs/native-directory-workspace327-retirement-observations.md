# Ordinary native observations for 327-page workspace retirement

This independent graph executes the published 327-page retirement component with its complete ordinary dependencies. The original 256-page path and published 327-page source checkpoint remain unchanged. The new campaign has 2,401 actual subject calls and 2,401 saved observations. It does not execute CR3 writes, privileged alias retirement, activation, lease operations, or a guest. Full Linux acceptance remains `HOLD`.

## Graph and execution counts

The explicit object order is claim, retirement, mapping, memory, initial paging, domain owner v2, E820 admission, and reservation checking. There are eight objects, 22 typed ABI records, eight real rel32 relocations, and fifteen exports. Every imported edge binds a unique actual provider with its complete signature and effect contract.

The original Core, Views, and Disjoint locks and official tool loaders remain in use. Both copies of every subject/reference object must match. The unchanged original cap24 native gate precedes linking from sealed object snapshots, and all relocated text bytes are bound. Thirteen generic gate, text, source, output, and stack functions remain complete unchanged functions from the published baseline. Owner v2 is selected explicitly and gets its own original reference build.

| Phase | Compiler processes | Native gate calls | Subject calls | Saved observations |
| --- | ---: | ---: | ---: | ---: |
| Successful fresh graph | 34 | 6 | 0 | 0 |
| Live observer using that graph | 1 | 3 | 2,401 | 0 |
| Saved observer | 0 | 0 | 0 | 2,401 |

The graph's compiler total is 28 subject/reference compiles plus six original gate compiles. The additional live gate compiler supports three rejection controls: missing mapping, missing domain owner, and duplicated E820. Three separate observation controls alter saved sample bytes; these are synthetic observer controls, not HIA mutants or extra native calls.

## Observed cases

| Entry | Actual calls |
| --- | ---: |
| Retirement check | 1,125 |
| Retirement prepare | 493 |
| Retirement validate | 749 |
| Initial claim | 34 |

Cases cover all nine paired phases, four dense A/D patterns, and eight independently constructed domain fixtures. Prepare and validate accept retired, unmapped phase `(1, 1)` only. Phase bytes do not establish that hardware has performed retirement.

The matrix includes retained prepare/validate/reprepare/revalidate histories; first-claim zeroing and nonfresh refusal; both roots' five aliases and two guards in each phase; legal A/D on every one of the 327 workspace leaves in either root; selected topology/current/candidate mutations; every proposal-header word; page-boundary changes across the saved input snapshot; late RAM failures; and full-u64 shape refusals. The selected current/candidate mutation set has 33 word positions. It does not independently mutate every table word, although every complete observed table is compared with the model.

The independent model preserves seven complete functions from the published owner-v2 retirement oracle with explicit 327-page substitutions. Expected bytes do not come from HIA output. Every input, proposal, and RAM-work buffer is compared in full, including retained tails and four-KiB allocation guards. Histories reuse the same live allocations. Refused prepare preserves its complete proposal; a nested provider may already have changed RAM work. Fresh claim zeroes all 1,339,392 payload bytes, including the 3,200-byte tail after the logical 1,336,192-byte owner. A second claim refuses without resetting retained payload.

The observer loads a fully written and sealed memfd, checks all file and loaded-text bytes, and verifies actual write/grow/shrink refusal. Saved replay rechecks source/tools, linked text/relocations, original gate receipts, all artifacts, invocation order, retained root identity, complete before/after buffers, and the oracle. It makes no new native calls.

## Source closure and preserved failures

The new builder explicitly includes all paths in both original author `SPECS` and `ABI_PINS`, while retaining their hash checks. Its native inventory has 242 files and its observer inventory has 266. The [inventory correction](../validation/native-directory-workspace327-retirement-20261222/closure-correction.md) lists the three original Git inputs and limits of earlier 243-, 239-, 225-, and 226-item records.

The old eight-object R1 diagnostic remains intact. The first corrected graph failed when default `/tmp` returned `EDQUOT` inside the unchanged stack decoder. Its six subject compiler outputs, three gate compiler outputs, three successful gates, and zero subject calls are separate from the successful cohort. After an actual private-directory write/fsync/full-readback probe, a fresh graph used explicit `TMPDIR` under `/home/qq`. No verifier or lock was weakened.

Fourteen source/inverse/refusal tests and a separate 2,401-case pure model preflight are recorded separately. Earlier failed source recovery and environment diagnostics are preserved.

## Stack and adoption boundary

The fresh graph's maximum measured entry requirement is 19,896 bytes. The unchanged policy computes `(19,896 + 8) * 3 + 4,096 = 63,808` against a 65,536-byte standalone budget. The remaining 1,728 bytes do not qualify a guest adapter, privileged transition, interrupt path, or full runtime caller. Those compositions require their own complete proof.

Entry wrappers marshal views; they do not prove physical ownership or reject every physical alias. Mutable proposal and RAM-work regions must be mutually disjoint and disjoint from immutable input. Intentional overlapping read-only subviews inside input remain permitted. Guest adoption must bind protected references, perform both roots' actual retirement and activation, preserve both four-KiB guards, and satisfy the lease's caller preconditions. This campaign does not close system/image lifetimes or SMP/NMI exclusion.

## Commands

Use fresh directories. The separate Make fragment exposes source, native, and saved targets. Override tool paths with `DIRECTORY327_RETIREMENT_CORE`, `DIRECTORY327_RETIREMENT_VIEWS`, and `DIRECTORY327_RETIREMENT_DISJOINT`.

```sh
python3 -I -S -B tests/test_directory_workspace327_retirement.py \
  --core-compiler /qualified/core/native-compiler-rebuilt-2 \
  --views-compiler-dir /qualified/views \
  --disjoint-compiler-dir /qualified/disjoint \
  --output /fresh/native

python3 -I -S -B tests/test_directory_workspace327_retirement.py \
  --verify-only /fresh/native/report.json \
  --output /fresh/saved
```

An existing qualified graph can be supplied with `--build-report`; that mode rejects compiler arguments. Saved mode rejects both compiler and build arguments. The original tool and source gates remain active in every supported mode.
