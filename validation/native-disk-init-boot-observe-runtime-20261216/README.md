# Native boot observation publication — revision 97

This increment moves seven boot observation publications into a native HIA function. The actual descriptor, memory, loader alias retirement, and timer hardware providers retain their existing responsibilities and ordering. The kernel now invokes `native_disk_init_boot_observe` for three counter updates, three status publications, and one captured caller RSP publication.

The parent is `06faba1536931a09024b06f12fd4e36473278cce`. There are 37 changed code files and 486 complete runtime source inputs. The source freeze verifies every runtime input against either the parent's Git blob or a declared candidate blob. These are measured repository and test facts; object counts are not a measure of Linux implementation completeness.

## Implementation

The ordinary disjoint native object has the four-word ABI `(view pointer, view length, event, value)`, no imports, and no privileged instructions. Event 0 increments the counter of an exact 16-byte observation record with unsigned wraparound. Event 1 publishes a full-width status in that record. Event 2 publishes an already captured caller RSP at offset 232 of an exact 512-byte memory record. Invalid full-width events and lengths return -22 before accessing the payload.

The calling contract is the existing single-BSP, interrupts-disabled, exclusive, nonreentrant boot ownership model. Bytewise publications are not atomic SMP operations. All four existing resident observation roots and their surrounding bytes retain their original ownership. The new function does not replace descriptor installation, CR3 operations, timer programming, or loader alias retirement.

Every one of the seven call sites is bound to actual argument bytes, the original physical root, the call target, and the full return-value guard. The count call precedes reloading provider arguments, and status inputs are captured before observer argument setup. The exact native call multiset contains 36 calls to 27 distinct exports: seven observer calls, four boot-progress calls, and one call to each other export.

The linked images contain 97 original native objects. The three bootcall metadata owners remain at indices 93, 94, and 95 with 672, 992, and 992 bytes; the ordinary observer is index 96 and contributes no bootcall metadata. Total metadata is 2,656 bytes. The explicit new runtime kind keeps the 94-, 95-, and 96-object default readers strict.

## Executed validation

| Validation | Actual result and scope |
| --- | --- |
| Native component build | Fresh native HIA object; two empty-PATH builds produce identical bytes; four ABI words; no external relocations. Original and final raw object are byte-identical, SHA256 `f4fb0423397606aaa8e0e039dc90ea0c31b80c6d075519d4e125562e00c45b03`. |
| Native host execution | 903 entries: 901 normal returns and two deliberate protected-memory-fault mutants. The normal returns include 831 guarded calls and 70 inaccessible-payload refusal calls. All 31 compiled source variants are accounted for. |
| New observer binding controls | 375 independently rejected controls over custody, metadata, raw ABI, instruction bytes, symbol identity, and physical views. |
| Retained activation and paging controls | Original 151 activation controls and 161 paging controls pass against the actual 97-object linked images. Strict 94/95/96 positive metadata fixtures pass for both ELF forms. |
| Changed production boundary controls | 153 controls from the production boot-progress and memory-admit test functions pass. Exact positive boot-progress multiset assertions execute. This is a scoped boundary run, not the complete legacy target matrix. |
| Original-object relink | Both real ELF forms bind all 97 original object texts, relocations, and exports; all seven observer sites and affected existing providers pass. |
| Final production QEMU validation | Six complete guest executions pass: four original loader-alias refusal cases and two normal positive cases across PC and Q35. Original behavior-observer functions and refusal oracles are unchanged. |
| Stack proofs | Boot maximum 20,320 / required 65,056 / capacity 65,536 bytes; fault maximum 3,984 / required 16,048 / capacity 16,384; syscall-exit maximum 55,984 / required 172,048 / capacity 262,144. All pass with 97 native regions and unchanged budgets. |
| Observer call graph | Four reachable native functions, export stack 2,440 bytes, seven direct call bounds of 2,448 bytes with zero caller debt; no observer path from fault or syscall graphs. |
| Workflow preservation | 96 targets retain all 94 previous targets in order; all 12 compiler producers remain. The receipt has 1,134 AST assertions: 947 previous assertions unchanged, 29 adapted, and 187 new or changed assertions. 57 actual component host-receipt assertions and the 96-target make dry run pass. The complete 1,134-assertion runtime receipt has not yet executed for this commit. |
| Evidence custody | Complete source freeze and every archive member are read back by byte length, SHA256, and Git blob hash. Test failures and uncertain transport attempts are retained separately. |

### Full native builds of earlier exact commits

The exact 94-object source commit completed its full native build and independent readback. Its seven priority target commands all pass, including the original exec-fetch and fatal-stop guests; the remaining 90-target matrix is an independent ongoing run.

The exact 95-object source commit also completed its full native build and independent readback: 473 source inputs, 95 objects, 30 assembly calls, both ELF forms, 1,664 bootcall metadata bytes, and all three stack proofs. Its report SHA256 is `51c9556bb06e7b96bb36553184e78c421713e4d7379b59216aebfdcad0608520`. Two original Linux reference guests passed before starting its unchanged 92-target matrix.

Neither an earlier native build nor the scoped original-object relink qualifies the complete 97-object runtime. A fresh full build and the original complete 96-target workflow remain required for this exact commit.

## Earlier failures preserved

The first guest driver stopped before executing a guest because the refusal replay image shifts all original native addresses by 96 bytes. The corrected driver binds that exact uniform shift while retaining original native text and other metadata.

The second guest attempt ran all six behavior cases successfully but failed its final source custody check because the observer lazily imported additional modules. All 206 previously frozen files remained unchanged. The final driver freezes the complete transitive static import closure before executing six fresh guests and passes final custody. The earlier six successful behavior observations are retained as part of a failed receipt; they are not substituted for the final successful six-guest run.

The first observed legacy-control driver failed before controls because its JSON record contained a bytes-valued replacement. The final driver serializes that value as explicit hex while applying the original bytes-valued control unchanged. Two unavailable launch identities were fenced against future execution with their exact request digests; their historical outcomes remain unknown.

The original evidence archive job passed local source, archive, and member validation and then failed during a Git blob upload. Its failure record and the independent export/upload recovery are retained. Remote-upload recovery does not alter a test result. The unchanged 6,479,652-byte archive was transferred in 132 parts, its full SHA256 was rechecked, and GitHub returned its exact expected blob identity. The original upload exit and subsequent upload timeout remain in the delivery receipt.

The exact 93 GitHub CI run failed an obsolete 90-object assertion in exec-fetch; subsequent code fixes it and the exact94 priority runtime test passed. The exact95 GitHub CI run failed the boot-progress distinct-export assertion. This increment checks the actual complete call multiset and its 36 calls / 27 exports / four progress / seven observer distribution. Both original failing CI logs and artifact metadata remain available.

## Evidence layout

- `root-summary.json`, `source-freeze.json`, `root-archive-readback.json`, and `original-boot-guest-controls-evidence.tar.xz`: original-object relink, three stack proofs, final and failed guest attempts, legacy boundary controls, exact source inputs, drivers, and raw native objects.
- `binding-unit-index.json`, `binding-unit-summary.json`, the three control reports, and their driver sources: 375 new and 151/161 retained controls, strict historical layouts, exact input provenance, and explicit unit scope.
- `component-workflow-index.json` and its component archive: native component builds, all host entries and variants, original/final object equality, and workflow checks.
- `final-provenance-review.json`: independent source, object, and workflow identity review.
- `original-tool-receipts.json`: original tool text retained without losing integer precision.
- `exact94-seven-priority-observation.json` and `exact95-complete-native-observation.json`: measured earlier exact-commit results, with scope limits.
- `prior-ci-observation.json`, `exact93-failing-ci.log`, and `exact95-failing-ci.log`: original failures and the relevant artifact metadata.

## Full Linux rewrite status

Whole-Linux acceptance remains HOLD. The current coverage inventory has 422 syscall entries: 39 in progress, 383 not implemented, and none complete. Its 347 source families contain three in progress and 344 not implemented. The 17 whole-system acceptance gates contain 12 in progress and five not implemented, with none accepted.

The large source-file inventory does not establish semantic inventory completeness. Evaluated Kconfig, complete UAPI, all architectures, driver identities, shared x32 behavior, and several assembly bootstrap, mode-switch, trap transport, and halt paths remain open. This commit closes a concrete native boot publication boundary and its scoped checks; it does not claim a complete HIA rewrite of Linux.
