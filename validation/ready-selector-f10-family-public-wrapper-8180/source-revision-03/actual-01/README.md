# Public wrapper revision 03: unique fixed-data observation

## Result and original invocation

The fixed revision 03 checker completed once as original terminal **`9d6782`, exit 0**, with tool-reported wall time 0.668911659 seconds. This was a synchronous original return: the initial and terminal are the same return, there is no session and there are no waits. The complete original execution and exact dispatch are retained in `original-execution.json`.

The original report status is **`FIXED_WRAPPER_BYTES_AND_CONDITIONAL_U64_TRANSPORT_PASS`**. It records one complete analysis and three finite local predicate controls. The source, manifest and recipe remain exactly the reviewed identities:

| Item | Git blob |
|---|---|
| Revision 03 checker | `2953131a21f5f4b0e773cc695204cd22bbe5e76f` |
| Fixed manifest | `c13eb134aa92398bdecdba948dbab0d934056f93` |
| Frozen recipe | `4e407c3f7364a722cde007123dd38cfdc00b67c8` |
| ROOT first-data gate | `8cf09ff53cae53a010d7f1d1c579b30882903e15` |
| Adopted preparation READY | `7b9e66f2f735e079f3f1fdb03dd78ae6305b2e20` |

The gate was fetched at its complete repository path in fixed commit `f2552baa4430134027908299d4205207393a8619`. Its complete returned file equals the fixed gate blob. The invocation equals the frozen recipe, including the cleared environment, isolated fixed interpreter, 65-second KILL bound, CPU 45 seconds and 512 MiB address-space bound. The gate is consumed; this source was not retried.

## What the saved result establishes

The report contains all nine complete public wrapper slices and their bounded raw instruction records, all nine complete private entry prefixes, the source parameter/slot associations, and the conditional wrapper transport traces.

| Module | Public .text start | Wrapper bytes / rows | Entry-prefix bytes / rows | u64 arguments | Earlier full private f0 byte association |
|---|---:|---:|---:|---:|---|
| dispatch_compose | 65500 | 99 / 21 | 106 / 17 | 6 | None in this scope |
| dispatch_failstop | 68442 | 99 / 21 | 106 / 17 | 6 | None in this scope |
| frame_content | 72909 | 99 / 21 | 106 / 17 | 6 | None in this scope |
| idle_compensation | 7069 | 89 / 19 | 92 / 15 | 5 | Canonical f12 |
| reserved_compensation | 11527 | 99 / 21 | 106 / 17 | 6 | Canonical f10 |
| restore_select | 71503 | 99 / 21 | 106 / 17 | 6 | None in this scope |
| rollback_compose | 32471 | 99 / 21 | 106 / 17 | 6 | None in this scope |
| stack_bounded_dispatch | 72371 | 99 / 21 | 106 / 17 | 6 | None in this scope |
| terminal_dispatch | 67765 | 99 / 21 | 106 / 17 | 6 | None in this scope |
| **Total** | | **881 / 187** | **940 / 151** | **53** | **2 earlier associations** |

There are exactly nine public CALLs and nine public RETs. Each wrapper passes complete 64-bit argument values and returns an unrestricted 64-bit value `q`. The result is not narrowed to a selector/status range.

Let `P` be public-entry RSP minus eight and `W = 16(n+4)`. The ordinary public activation is `[P-W, P+16)`; argument qwords start at `P-W` with 16-byte stride, and the result qword is `[P-64, P-56)`. The saved outer BP occupies `[P,P+8)`, and the incoming outer return word occupies `[P+8,P+16)`. The private CALL adds a separate return word at `[P-W-8,P-W)`. Both return/control levels remain explicit in the relation.

The conditional private return must reach the exact wrapper continuation, restore public RBP/RSP, write the designated complete u64 result and preserve the rest of the protected public activation. Callee preservation of nonvolatile registers and external control state remains an explicit premise. The entry-prefix check does not prove the rest of a private callee.

The two earlier complete private f0 byte associations are rebound to current complete object/source bytes. Their previous scopes are preserved. **The remaining seven complete private f0 bodies are not proved by this method.** No complete transitive numeric stack bound, unconditional external ABI, complete compiler correctness, kernel runtime, IRQ, scheduler, SMP or hardware qualification is asserted.

## Corrected source inventory and retained history

The result confirms 132 unique template authoring definitions and 133 unique numeric authoring definitions. The only inserted ordered name is `keyword`, immediately after `is_word`, at index 33; the original construction maps it to `f33`. The template has the single exact placeholder, and the numeric source has none. The complete 23 selected lowering definitions and the original HIA source-chain requirements retain their reviewed identities.

The revision 02 failure `b0d49e` and READY `8029ff1d7d048b7f72c87a89178878629b446a9d` remain unchanged. That failure occurred before wrapper analysis because the old checker required 133 definitions for both authoring texts. The revised source is a distinct first observation.

There was also a small **pre-dispatch saved-metadata diagnostic failure** in this turn. The first in-memory comparison treated the recipe's source/manifest envelopes, which additionally contain a repository path, as identity-only dictionaries. It rejected before any Git-path fetch or host/checker dispatch. The diagnostic and its complete source/rendered return are retained. The corrected comparison explicitly requires the exact path-bearing schema and compares the complete identity trio, while preserving exact invocation/input/host/limit comparisons. No subject input, checker, manifest, recipe or saved result changed.

## Original custody

The complete report is **948,496 bytes**, Git `64c96d19ef6ae8c6872cee134d0be269e66dcc05`, SHA256 `75735ead703fa068e8011b39607925d0a8e2bd55b267fe66f19e13ff6a6a8aed`.

The original begin record is **26,766 bytes**. Stdout is **782 bytes** and stderr is empty. The report contains 41 complete before receipts and 41 complete after receipts: 35 fixed data roles, the checker, its manifest and four hosts. It asserts all 41 pairs equal and has no first failure. The original JSON is preserved byte-for-byte, including integer stat lexemes; it was not parsed and reserialized to make the archival report.

The output directory contains only `begin.json` and `wrapper-data-result.json`. Both the method failure file and admission-failure file were absent at capture.

A new read-only size inventory ended as `cf7388`, exit 0. It showed that the report was too large for one conservative Base64 transport response. Three bounded new read-only captures then returned:

| Report interval | Original terminal | Exit |
|---|---|---:|
| [0,350000) | `e3bf33` | 0 |
| [350000,700000) | `fbc5e6` | 0 |
| [700000,948496) | `20c8ac` | 0 |

Each capture read the same six complete ordinary files, totaling 1,086,587 bytes, with stable before/after stat and whole identities. Those six receipts agree across the three captures. The three adjacent raw report pieces reconstruct the complete original identity exactly. The first capture also preserves the complete begin/stdout/stderr bytes. Every capture's exact source, command and complete original tool return is retained; there was no subject replay or truncated transport.

The full report, begin and streams have each been created as their exact Git blob and read back in full. The manifest lists all remaining immutable preservation leaves. This publication records the original result; independent saved-result review remains a separate task.

## Conditions that remain active

All eleven original preconditions are preserved verbatim in the complete report and execution record. They include normal memory/control completion; the supplied full-u64 external ABI; nonwrapping ordinary RAM stack addresses; physical as well as logical separation; callee result/control/nonvolatile preservation; an explicit callee frame condition; unchanged earlier private proof conditions; absence of interfering asynchronous or external writes; and independently consistent CET/control-flow state.

No old author, decoder, compiler, constructor, HIA target, CPU emulator, native owner, loader, device or guest was invoked. The nine fixed object files were ordinary data. ROOT remains the sole ref writer.
