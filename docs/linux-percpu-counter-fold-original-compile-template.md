# Per-CPU fold: fixed original views compiler template

## Current status

This is a source-only preparation for compiling the frozen numeric fold leaf twice with the original released views compiler. The new observer has not been imported, parsed as Python, run, or used to start a compiler. No model, restorer, linker, provider, native entry, library, guest, or CI was run while preparing this package.

The executable qualification constant is `PREREQUISITES_SHA = None`. Its first gate refuses before explicit project input reads, output creation, loading of fixed project helper definitions, or a subprocess. The pending qualification JSON keeps all actual report identities, paths and observed counts null. The HIA source reviews and model-driver source reviews are retained as source reviews; they do not stand in for an actual model or numerical saved-data result.

## Frozen subject

The original source is `src/linux_percpu_counter_fold.hepta`, Git blob `33a2d22c66ee75466e992dd2f8aa278023b9ebe7`, 5,300 bytes, SHA256 `c2f1e7ad951fbdf696e96d6623b10eb7232451b9031a146976dda4a1f14c8efe`. Its ABI is `77bb4ddcdea54d521fa13224f9e5acdbae75ca29`, source relation `00a572a07a382727441f50e67417a4ae36d9e1fd`, and documentation `b6ec688cd993da129635bf0a9b9f991c4ab014ff`. None of these files is changed.

| Property | Fixed requirement |
| --- | --- |
| Public export | `native_linux_percpu_counter_fold_snapshot` |
| View shape | Read-only observation of 24 bytes, distinct mutable output of 16 bytes |
| Machine arguments | Four words, original six-word public maximum unchanged |
| Return | Private component u32 status; success 0 or shape refusal 1 |
| Effects | Read, write, trap; mask 14 |
| Metadata | HIALVW01/version1, one 320-byte record plus a 32-byte header |
| Parameters/result/contract | [6,7] /3 /1 |
| Imported providers and external CALL relocations | Zero |
| Literal source inventory | Three functions, 14 blocks, 54 typed value lines plus one unit store, 14 terminators, 69 statements, five local calls |

The existing ABI uses a singular `export` field. The new `ordinary_observation_abi` checks that exact original field and the original metadata field names, then maps them to the canonical descriptor expected by the unchanged frame observer. It does not rewrite the source or ABI and does not lower the trap effect.

The numeric leaf captures three words at offsets 0, 8, 16, sign-extends the low 32 bits of the local word, proposes G+(L+A) modulo2^64, and writes the proposed global value and zero local value into the separate output. Compiling this leaf would establish neither that the inputs came from a fresh protected CPU slot nor that any actual per-CPU counter was updated. The 16-byte wire output is not a Linux native struct layout or authority to store eight bytes into a four-byte local slot.

## Derivation and unchanged code

The immediate baseline is `tools/check_linux_vm_committed_as_batch_objects.py.in`, Git `6290864e2e3d2d776c5a132c0d50686367733417`, 35,182 bytes. The baseline's independent review `4b74750602b936ad9d536cf58003e41c05422817` and root review `9f3063122380833a48456a71ad67fa936977c330` are fixed data inputs.

The new observer is `tools/check_linux_percpu_counter_fold_objects.py.in`, Git `0cb194ca704c9c2bd8e7095a53b6f50889444d44`, 38,248 bytes, SHA256 `bf80a5fc6aeb1f0f8b0d0fe951c435dd94b37ae71b419697347ecee092fd1a44`.

Five complete literal replacements describe the full derivation: header/constants, ABI field adapter, source-review contracts, future prerequisite contracts, and the component-specific main definition. Reversing all five replacements reproduces every byte of the baseline. The relation file contains both sides of every replacement. This was checked as generic text; no Python AST or candidate code was evaluated.

Twelve complete definitions remain byte-identical: `need`, `identity`, `read`, `save`, `json_bytes`, `frame_functions`, `views_inventory`, `inventory`, `exact_id`, `under`, `exact_json`, and `check_restoration`. The main definition has six literal changes: two component schemas, the fixed 40-file catalog count, source block/value counts, and explicit false CPU/lock/SMP/publication qualifications. Its original process order, input copies, canonical object binding, final rereads and BaseException cleanup remain intact.

The existing source manifest `e5d8f0e905f25924fff533d8522d16b06dc501c3` still says source-only and pending review at the time it was frozen. The observer preserves that historical content and separately binds the completed original HIA peer and root reviews. It does not edit a historical manifest to claim a later result. Both reviews of the fixed ca17 model driver are also checked separately.

## Fixed inputs and original restoration

`compatibility/linux-percpu-counter-fold-compile-inputs.json` fixes 40 repository files, totaling 1,463,802 bytes. All 40 complete remote blobs were read back and checked for byte length, SHA256 and Git identity during this preparation. These include all 24 original model dependencies, the unchanged ca17 driver, both HIA source reviews, both model-driver source reviews, the original compilation helpers, original archive manifest/receipt, and the reviewed baseline observer.

The ordinary-only restorer remains exactly `tools/restore_linux_vm_commit_policy_views_compiler.py.in`, Git `1c4428deba4c90d10159d0b0e405b1edd75a105e`. Its schema remains `heptakernel.linux-vm-commit-policy-original-views-restore.v1`. This package neither edits it nor invokes it.

That restorer checks the complete retained b74a archive, all 262 physical tar members and 698 logical identities, and restores only 43 original ordinary compiler files plus one original qualification report. Its complete result has 49 regular files, including four original custody copies and its report. Restored files remain data with mode 0600. The new observer requires the unchanged complete restoration receipt and rereads the whole restored inventory.

The fixed original compiler is 810,457 bytes with SHA256 `58c29b2e61579f436b1231e89a1eb81b5cfa1fcf6036938f7fdb74e37781a3c4`. The original views lock, producer source, four executable images and released profile are rechecked by the unchanged inventory function. No successor is bootstrapped or substituted.

## Future actual qualification gate

An eventual binding must preserve the original observer template and create a separately reviewed bound version with the exact digest of a real qualification document. The current package provides no such digest or result.

The qualification must bind the raw actual ca17/17640 model report, its complete 30-file directory, the exact original driver bytes, and an actually completed independent saved-data review. The model's 25 input identities must equal the 24 original dependencies plus the fixed driver. All 29 artifacts apart from the report must be present with their original bytes and mode 0600, with no missing or extra file and no symlink.

The actual receipt must retain the original 2,000,000-step and 32-call-depth limits, its three pre-entry alias refusals, the actual positive ordinary count within the original 3,000-case limit, and consistent attempt/entry/return counts. The observer does not enumerate fixtures or invent the eventual ordinary count. It reads the source-structure values already recorded by the original parser; it does not implement a new HIA validator.

The expected model schema is `heptakernel.linux-percpu-counter-fold-source-model.v1` with status `SOURCE_MODEL_NUMERIC_PASS`. The expected independent saved-data schema is `heptakernel.linux-percpu-counter-fold-saved-data-review.v1` with status `SAVED_DATA_NUMERIC_REVIEW_PASS`. That review must name the exact raw model receipt, affirm complete original-byte rereads and no JSON/trace rewriting, and report zero new parser, model, driver, author, compiler, linker, subject, library, provider and guest executions. Both actual receipts must keep CPU/lock authority, live SMP/atomicity, actual per-CPU publication and runtime qualification false.

## Future process and object contract

The CLI retains the five original arguments: `--repo`, `--restored`, `--evidence-root`, `--prerequisites`, and `--output`. The Python flags remain `-I -S -B`. Output must be fresh and separate from all input roots. This describes the source interface only; the delivered None gate prevents a run.

After all real prerequisites and original inputs pass, the unchanged fixed frame helper would make exactly two calls to one copied original 58c compiler, each with empty PATH, LC_ALL=C, the complete original HIA source on stdin, and the original 120-second timeout. Only that copied compiler is executable; the restored original directory remains unchanged. No VM compiler, linker, model, provider, prelink gate, subject entry, dynamic library or guest is in this path. The compiler's own HIA processing is necessarily part of compilation; the zero model/parser boundary excludes any additional original 17640 interpreter or new validator.

The two full stdout objects must be identical, both stderr streams empty, and the saved `ordinary/original.o` equal to both stdout objects. The unchanged canonical reader checks the complete ELF header, exact section layout and EOF, padding, both string tables, null/local/export symbols, export span and all 352 metadata bytes. It allows no imported symbol or external CALL relocation for this component.

Every fixed input, all 43 original compiler files, all saved input copies and their original modes, every command stream, the original object and the full output inventory are read again before the PASS receipt is retained. The inherited failure path catches BaseException, removes an unverified report first, protects secondary inventory/failure-report work, and raises the original failure.

The planned successful output has 85 files before the final raw report and 86 including it: 40 repository copies, five fixed invocation-input copies, 30 original model files, two separate driver/review copies, three compiler-input copies, four command streams and one object. These are source-derived layout counts, not observations. No output, object, model result, numerical review or compiler receipt exists from this preparation.

## Qualification boundary

This template prepares original compiler admission and exact object custody for one ordinary numeric leaf. It supplies no stack qualification, Linux syscall integration, live accounting, lock/interrupt handling, CPU selection or migration protection, fast/CAS/retry behavior, atomicity, current-task authority or live publication. Those obligations remain separate. Full Linux acceptance remains HOLD.
