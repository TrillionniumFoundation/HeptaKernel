# Initial domain-paging compile-only qualification

This workflow qualifies native compilation, original-object custody, ordinary prelink admission, complete static linking, and standalone stack analysis. This source checkpoint has not run. A success receipt must come from an actual same-HEAD workflow. Neither this document nor the authored ABI supplies execution evidence.

The HIA/ABI remain the exact a966205ba3851edc3ec65dcab94f0d9371334546 bytes. The strict builder is `tests/default_task_domain_paging_build_support.py`. The phase is initial construction: six retained pages, generation 1, no anonymous pages, and current metadata equal to the bound domain's claimed metadata. The full phase and external provenance contract is in `docs/native-default-task-domain-paging.md`.

## Narrow trigger and original producers

The workflow runs only on `codex/hia-task-domain-paging-compile-*` branches. A matching job guard applies even to manual dispatch. There is no main or pull-request trigger. A source-only branch does not authorize this job. The 45-minute timeout and `cancel-in-progress: false` remain unchanged.

The original Hepta checkouts remain pinned to Core `f33d8da316de8fdf27b504371f1a5310997ff548` and kernel `565ee9bb13c06e6aaf748611747617379b76c4c2`, under the already ignored `.toolchain/` paths. HEAD must equal GITHUB_SHA; the complete working tree must be clean before and after. No ignore rule is broadened.

All five producer commands and their final qualification/readback block are retained from the preceding domain-owner workflow: Core, kernel, linked views, linked subviews, and linked disjoint views. No lock, capacity, limit, qualification, or upstream source changes. Those producers execute their original released qualification programs; they are not new paging/owner subject entries.

## Complete original owner reference

No owner object SHA is guessed. The builder first invokes the unchanged strict domain-owner builder in `owner-reference/`. It reproduces the exact source and ABI, performs two identical empty-PATH compilations, uses the original capacity-24 gate on the one-object/three-record/zero-relocation graph, binds complete text and all three exports without loading the subject, and rechecks its original standalone bounds and every source/tool/output.

The paging builder then independently double-compiles the caller and original owner source. The owner's complete object must be byte-for-byte equal to the strict reference. The predecessor source binding also preserves its full ABI, 18 exact derived helper bodies, and six unchanged old consumer sources.

The component stage therefore performs **six object compilations**: two for the independent reference and four for the combined graph. These are recorded separately. No compiled paging or owner export is called.

| Combined graph property | Required value |
|---|---:|
| Complete objects | 2 |
| New caller | 1 |
| Complete original owner object | 1 |
| ABI records | 6 |
| External relative call relocations | 1 |
| New exports | 2 |
| Preserved original exports | 3 |
| Complete exports checked | 5 |
| Native gate capacity | 24 |
| Combined ABI metadata bytes | 1984 |

Each metadata section is 32 + 3×320 = 992 bytes. Both are 8-byte aligned, so their explicit ordered concatenation is exactly 1984 bytes, with no extra padding or records.

The original gate receives immutable memfd-sealed copies, seal mask 15. Its complete 256-byte output, two-object order, and unused zero tail are retained and reread. Reference and combined graph use two original gate invocations total. The released gate's own loader/execution remains allowed; this is not a whole-process zero-CDLL claim.

Subject libraries remain static ELF file bytes with no undefined symbols or dynamic relocations. Only the caller's one declared imported-call displacement may change. The complete owner's text is unchanged. All five export extents, two non-overlapping whole texts, original metadata sections, and explicit link order are checked. Neither subject library is loaded or exposed to a caller.

## Receipt-inclusive extent evidence

The image is 24704 bytes: six tables plus a 128-byte receipt. Exclusion must cover the entire image.

The strict binding records complete hashes for `pg_config_extents` and `pg_config_disjoint`. Each exact function must use 24704, and must not substitute the 24576-byte table-body extent. The ABI separately binds image24704, copy8192, guard4096, and context122880. The final workflow rereads this evidence.

These ordinary scalar checks do not prove actual pointer-to-physical identity, another task's resource exclusion, unique physical bootstrap ownership, or whether a root is active. All such bindings remain external.

## Every complete standalone stack graph

The original analyzer and policy are unchanged. After final linking, every one of the five complete export graphs is analyzed, including the new caller's real frame and every reachable owner helper. Prior component numbers are not substitutes.

```text
complete_peak = 8 + native_export_transitive_bound
required_bytes = 3 * complete_peak + 4096
required_bytes <= 65536
```

The 8 bytes are the entry return slot. Each graph must have a return site and no unsupported handoff. Complete function and critical-chain information is retained. Any excess fails the build, preserving partial measurements; no reservation, multiplier, or reserve changes.

The future boot65536, fault16384, syscall262144, and IRQ262144 whole-image proofs remain separate. This initial-only component does not update live anonymous mappings, activate CR3, or qualify default VM/usercopy.

## Same-HEAD readback and failure preservation

Preflight snapshots the resolved source/Python/compiler-lock closure plus eight explicit CI inputs: this workflow, its CI document, existing gitignore, and all five producer scripts. Every snapshot is compared with its exact Git blob at HEAD. The actual closure determines the source count.

The command is:

```text
python3 -I -S -B tests/default_task_domain_paging_build_support.py
  --core-compiler build/core-compiler/native-compiler
  --disjoint-compiler-dir build/link-disjoint-compiler
  --output build/default-task-domain-paging-native
```

Before success, the workflow rereads all five qualifications, the strict original owner reference, every compiler stdout/stderr/object, sealed gate input/output/workspace, linked bytes, metadata, all stack results, source snapshots, tools, and the complete output inventory. It requires the same clean Git HEAD and unchanged source bytes.

Each command records its arguments, start/finish times, status, return code, and complete stdout/stderr identities. The builders write failure reports in finally blocks, preserving incomplete object generations, reference artifacts, gate data, and partial stack receipts. Always steps inventory and upload complete or partial directories. Partial output or an expected count is not success.

The final markers are `HEPTAKERNEL_DEFAULT_TASK_DOMAIN_PAGING_COMPILE_RECEIPT_BEGIN` and `..._END`. The receipt schema is `heptakernel.default-task-domain-paging-compile-ci.v1`, status `COMPILED`. It separates four combined-graph compilations, two reference compilations, two original gate calls, and zero subject entries.

Original producer/gate execution does not grant new behavior. Paging/owner entries, physical page accesses, actual bootstrap allocations, privileged subject operations, guests, deliberate-fault probes, protected-memory probes, and changed-subject-machine-code executions remain zero. New runtime qualification and full Linux acceptance remain **HOLD**.
