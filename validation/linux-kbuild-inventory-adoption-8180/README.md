# Explicit Kbuild selector inventory adoption

The revised new consumer completed one actual invocation over nine complete original inventory ledgers and produced 26 explicit profiles. The original 21-directory matrix remained byte-for-byte unchanged. The status is **PARTIAL_EXPLICIT_SELECTOR_INVENTORY_CONSUMED_NOT_EVALUATED_KCONFIG**. No configuration is activated, the inventory is incomplete, and the whole Linux rewrite remains incomplete.

## Code and source contract

The public entry point is [tools/linux_kbuild_inventory_profiles.py](../../tools/linux_kbuild_inventory_profiles.py), blob `4f6aa84df5d3590ff9791de9e27686e1493dab1d`, 29,597 bytes. It loads the complete fixed selector `f4008ea029e638f73c838c160b2ed9e5286863e9` and its 34 complete inputs from [the architecture source package](../linux-kbuild-arch-profiles-8180/README.md). Linux commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d` and root tree `d07c331ebf5acbde9ebf9caea9eac6e33b07ad77` remain fixed.

The complete old resolver source `b68e09abb2b491e4a1770a1979173ec16876e2b1` is read only as data. The new consumer's exact copied pure `literal_target` function is checked against the full original function span. No old inventory module, CLI or build function is invoked.

The [request file](../../compatibility/linux-kbuild-inventory-profile-requests.json), blob `961d20c141e77329a17ffb1e7afb8b2bff45035a`, contains 21 directory names and five aliases: i386, x86_64, sparc32, sparc64 and parisc64. Host x86_64 is explicit fixture data, not an observed host. Final-invocation premises and unresolved include effects remain attached to each selector result.

[consumer-trace.json](consumer-trace.json) documents a scoped inspection of 25 complete repository files and the actual legacy workflow consumer. It is not a repository-wide search. Complete referenced producer, resolver, documentation and workflow text is preserved under reference/.

## Original inventory inputs

The inputs came from original successful run **44925195157**, attempt **1**, job **136909631020**, head `91dd3a68d956730b3944e6d8569deaa442085b17`. That run was read, not dispatched or rerun.

Artifact **14714644342** is the complete 13,290,286-byte original ZIP, SHA-256 `a9e07de928b1e49bd5179f21b570d65e11bc408ec7ae9c84dbd40d58ef028c57`, equal to its API digest. All 25 members, 101,284,612 uncompressed bytes, were read through CRC validation. Nine selected data files were copied with mode 0600:

| Original input | Bytes |
| --- | ---: |
| report.json | 4,323 |
| source-paths.jsonl | 20,179,519 |
| directory-objects.jsonl | 1,079,678 |
| kconfig-source-edges.jsonl | 422,812 |
| kconfig-literal-targets.jsonl | 857,819 |
| kconfig-literal-targets-report.json | 1,436 |
| kconfig-arch-matrix-memberships.jsonl | 7,667,304 |
| kconfig-arch-matrix-union.jsonl | 522,093 |
| kconfig-arch-matrix-report.json | 11,456 |
| **Total** | **30,746,440** |

Complete run/jobs/artifact responses, member identities and selected input identities are in original-inventory/. The full original ZIP is retained as 34 ordered base64 parts bound by [zip-custody.json](original-inventory/zip-custody.json). Every remote part was read back, decoded canonically and checked against the whole original size, SHA-256 and Git identity. This is the original ZIP, not a repacked subset. The public acquisition-method template omits the temporary signed URL; no credential or signed URL is included.

## Observed failure and bounded repair

The first new consumer, `4aeb50e7a970e553c12ea08e71b5fe7139ce8ade`, exited 1 because the old report lacks the later-added `git_tree_objects_verified` field. Full tree reconstruction preceded the failed lookup. The output directory had not been created. Original source and the complete failed terminal remain in history/ and actual-01-failure/.

[consumer-revision-2.patch](consumer-revision-2.patch) adds a pure count-contract helper and connects its receipt in validate_inventory/run. Twenty-two other top-level functions or classes retain complete original bytes. Required path/directory counts must be integers equal to observed values. If the optional verification count exists, its type and value must match. If absent, the new receipt records `present: false`, `reported_value: null` and `MISSING_IN_ORIGINAL_REPORT`.

The independent complete Git tree reconstruction and fixed root are still mandatory. The new 6,285-tree count is an observation made by this consumer, not a field attributed to the old report. No old report was edited. A new bounded pure count test accepted missing/correct-present cases and rejected 17 malformed/inconsistent counts; original method/result/terminal are retained.

## Revised actual result

The revised public CLI was invoked once and exited 0. [actual-02/report.json](actual-02/report.json), blob `1731047cd6bbecdad3ac1ebd23df0fdee11604cd`, is its complete original report. [actual-02/terminals.json](actual-02/terminals.json) retains exact argv and original process terminal. The first failure was not replaced or reclassified.

| Observed relation | Result |
| --- | ---: |
| Tracked paths | 96,081 |
| Directory ledger entries | 6,284 |
| Independent tree reconstructions including root | 6,285 |
| Explicit profiles | 26 |
| Original lexical edges per profile | 1,935 |
| Projected edge rows | 50,310 |
| Reachable-file membership rows | 44,219 |
| Complete output files | 79 |
| Complete output bytes | 51,184,815 |

The legacy 21-directory matrix retains 35,713 memberships, a 1,900-file union and a 1,684-file intersection. All nine original inputs were reread byte for byte after producing the new outputs.

Each profile preserves its complete selector receipt, every original edge with the extra projection, and shortest-parent witnesses for possible root-reachable regular files. Only known nonempty safe SRCARCH/HEADER_ARCH values are substituted. Undefined, empty or unresolved values remain literal operands with explicit unresolved records. Non-directive contexts and nonregular/unresolved targets are not followed as regular files.

The UML request keeps SRCARCH=um and projects HEADER_ARCH=x86 under the explicit host fixture. Its possible reachable set grows from the old 1,688 to 1,690 files: `arch/x86/um/Kconfig` and `arch/x86/Kconfig.cpu` are added, with no removals. This is lexical possibility under stated premises, not active configuration.

All 79 original output files are retained in the 5,093,520-byte tar.gz, SHA-256 `d7939fad298008389d0840fd048ad247522b933ec302ef87d5de899261ef1398`, encoded in 13 ordered parts. [archive-manifest.json](actual-02/archive-manifest.json) binds every member's complete bytes and observed mode. All members were compared with original output files. Archive timestamps are normalized to zero. Every remote part and whole decoded archive were verified.

## Validation history and retention failures

The initial synthetic suite actually ran once: six profiles, 221 assertions and 12 negative controls. Its complete original 17,470-byte method and result remain. The final public test updates only the consumer pin and moves its output into a build directory, avoiding the committed historical result. That final public test revision was not rerun. The new 17 count controls and revised full-input CLI are separate actual observations.

After the consumer succeeded, the first data archive attempt hit ENOSPC and retained exit 1. A later read-only whole archive/member check exited 0, and remaining part copies were saved through immutable Git blobs. The unsuccessful first local workflow-candidate copy is also retained. A whole-string helper decode hit a regular-expression stack bound; the corrected aggregate check used canonical 4,096-character decode blocks and retained that note. These were data-retention operations, not consumer reruns. No original or other task's file was deleted.

All new consumer and recovery work here made zero Make, shell-macro, compiler and native calls. No previous 77-request architecture suite or old inventory workflow was replayed.

## Candidate pipeline adoption

[inventory-entry-proposed.patch](inventory-entry-proposed.patch) is a text candidate against full workflow `bf16e71a1e5dcce2cf8b3cf60ec282ecf0aef9e4`. The complete candidate is `62b6be590dd1d950920447eeacbd07ad3b355b8f`: five hunks add 23 lines and preserve all original commands.

Both PR and main-push path filters gain the consumer, selector, request, fixed-source package and two data-test paths. The existing parser-test step gains the new pure data test. A new step after the old matrix consumes the complete inventory, and its output directory is included in the artifact. The old 21-profile command/assertions and ordinary compiler probes remain intact.

Missing trigger paths in the initial candidate were a real review finding and are corrected. Complete prior/current text, patch and forward/reverse whole-source comparison are retained. This package has not changed the active workflow or dispatched it; applying the reviewed candidate is a separate ref-writing action.

The new data-only entry point accepts:

```sh
python3 -I -S -B tools/linux_kbuild_inventory_profiles.py \
  --repo . --inventory restored-inventory \
  --requests compatibility/linux-kbuild-inventory-profile-requests.json \
  --output build/new-explicit-profiles
```

The output directory must not exist. The inventory must contain the exact nine complete ledgers; a log excerpt or invented report cannot replace them.

## Remaining boundary

General GNU Make semantics, complete includes, generated files, shell substitutions, Kconfig dependencies/choices and configuration satisfiability remain unevaluated. The bounded fixed-source root mapping and direct architecture projection do not close these dependencies. Existing lexical contexts are inherited from original ledgers; this consumer does not independently reparse every original Kconfig blob.

Every profile and final report retains these limits: no activated config, partial inventory and no full rewrite completion.
