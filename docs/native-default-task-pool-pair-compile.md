# Paired initial pool admission: compile-only qualification

This workflow qualifies compilation and static linking of `src/default_task_pool_pair.hepta`. At authoring time the new component has not been compiled or executed. A future successful same-HEAD run must produce COMPILED; source review is not that receipt. The previously qualified default-task authority is a different subject and supplies no execution credit.

## Trigger and unchanged producers

`.github/workflows/native-default-task-pool-pair-compile.yml` accepts the narrow push prefix `codex/hia-task-pool-pair-compile-*`. The job independently requires that ref prefix, including for manual dispatch. The source-only branch cannot execute it. There is no main or pull-request trigger.

The original 45-minute limit, non-cancelling concurrency, pinned checkout action, Ubuntu 24.04 and Debian trixie slim environment remain. All five original bootstrap commands and qualifications are retained: core, kernel, link views, link subviews and link disjoint. The fixed Hepta revisions remain core `f33d8da316de8fdf27b504371f1a5310997ff548` and kernel `565ee9bb13c06e6aaf748611747617379b76c4c2`. The checkouts use existing ignored `.toolchain/` paths; no broader ignore is added.

The final receipt rereads the original upstream identities, locks, sources and native generations. Core B1/B2/B3 and empty-PATH successors remain checked; all three view profiles retain their original three successor rebuilds and four byte-identical native executable requirement. Subviews remains a full prerequisite even though this subject uses disjoint and views.

## Exact static subject

The new caller and both complete original PMM providers are each compiled twice with an empty PATH. The six object compilations are not subject entries. The caller uses disjoint; discovery and pages use views.

The original cap24 gate must admit exactly three objects, six ABI records and two external rel32 calls. The four exports are the two new pool-pair exports and `native_disk_init_pmm_discover` / `native_disk_init_pmm_pages`. Complete provider object hashes remain respectively:

- `bc3b888499baf36a8b9649594e2ef9858264ff88521c235d50400444ea247f3d`
- `e302b7c3687e6e12a050c02193689c1899ce2af2e7cccf0f29883ccf8cb8a3d7`

The full native gate output is 256 bytes. The original gate source, lock, complete object/text and workspace are saved and reread. The subject link consumes the same sealed memfd objects with seal mask 15. All three complete linked texts must match their raw objects except the two declared rel32 fields; both provider texts remain unchanged. The final ordinary metadata is exactly 2,016 bytes, with original section order caller/discover/pages and record counts 4/1/1. No mixed privileged gate is claimed.

The subject shared library is never loaded through CDLL and no subject export is called. The original compilers and cap24 gate retain their established native execution and loader paths. Thus the receipt explicitly does not claim that the whole job performs zero CDLL operations.

## Four complete export stack proofs

Each export is analyzed in the complete linked graph by the original analyzer and policy:

```text
with_one_call_return_bytes = 8 + measured_export_bound
required_stack_bytes = 3 * with_one_call_return_bytes + 4096
required_stack_bytes <= 65536
```

Neither old provider bounds nor source-size estimates can replace these four measurements. Partial measurements and actual failures remain in `standalone-stack.json` and the failed component report. The work buffer 53,504 bytes and pair buffer 49,408 bytes are external roots, not native stack allocations.

This standalone result does not prove future physical placement or a full boot/fault/syscall/IRQ graph. Those future reservations remain 65,536 / 16,384 / 262,144 / 262,144 bytes with the same three-times bound plus 4,096 reserve.

## Same-HEAD receipt and failure custody

Preflight requires clean source state and HEAD equal to GITHUB_SHA, resolves the complete actual builder closure, parses its Python sources, and snapshots all inputs. Workflow, CI document, ignore rules and five bootstrap entry files are separately bound. Source count is measured rather than copied from another component.

The final stage invokes strict `native.verify`, reruns original producer validators, rereads all sources, tools and complete output inventories, checks exact Git blob identities at the same HEAD, and again requires clean source state. The resulting schema is `heptakernel.default-task-pool-pair-compile-ci.v1`, status COMPILED, in `build/default-task-pool-pair-ci/report.json`. Printed markers are `HEPTAKERNEL_DEFAULT_TASK_POOL_PAIR_COMPILE_RECEIPT_BEGIN` / `HEPTAKERNEL_DEFAULT_TASK_POOL_PAIR_COMPILE_RECEIPT_END`.

Each original command has its complete stdout/stderr, arguments, timing and status. The always-running preservation step inventories complete or partial output without inferring execution counts. All five producer directories, component objects, source snapshots, admission records, stack reports, command logs, environment and final receipt are uploaded on success or failure.

All new subject counters remain zero: caller entries, original PMM-provider entries, physical page accesses, actual bootstrap allocations, privileged subject entries and guests. Runtime qualification, firmware provenance, exclusive bootstrap authority, old VM-consumer compatibility and task activation remain false; full Linux acceptance remains HOLD.

The component command is:

```sh
python3 -I -S -B tests/default_task_pool_pair_build_support.py \
  --core-compiler build/core-compiler/native-compiler \
  --views-compiler-dir build/link-views-compiler \
  --disjoint-compiler-dir build/link-disjoint-compiler \
  --output build/default-task-pool-pair-native
```

A strict saved report can be reread using the same script with only `--verify-report build/default-task-pool-pair-native/report.json`. Neither command calls a subject export.

Ordinary behavior and the complete physical bootstrap/consumer integration require separate reviewed qualification. Recomputing a plan or initializing another empty output does not grant a second live allocation of the same physical pages.
