# Native HIA borrowed-view linking: retained originals

The final bootstrap and integrated Make qualification both passed. This is a
bounded ordinary-user-space HIA module ABI qualification. It performs no guest
execution and closes no full Linux gate or complete syscall obligation.

| Final observation | Result |
| --- | ---: |
| Byte-identical native compiler generations | 4 |
| Compiler executable size | 810,457 bytes |
| Expected source refusals | 23 |
| Native prelink object observations | 38 |
| Raw parser cases with protected boundaries | 29 |
| Actual cross-object call profiles | 22 |
| Actual positive cross-object calls | 86 |
| Separately compiled compiler controls | 8 |
| Exact Core/scalar output and refusal comparisons | 27 |
| Guest executions | 0 |
| Full Linux acceptance | HOLD |

Compiler identity:
`58c29b2e61579f436b1231e89a1eb81b5cfa1fcf6036938f7fdb74e37781a3c4`.
The four complete executables were generated natively with an empty `PATH`.
The 27 legacy comparisons include reconstruction of the unchanged scalar
compiler from its own HIA source. Core function/block/instruction capacity
limits and first refused sizes are retained in those comparisons.

## Contents and exact authority

`originals.tar.xz` contains complete raw files rather than only summaries:

- `bootstrap/`: the fresh final source authoring, locked input copies, complete
  four-stage native compiler chain and bootstrap report.
- `qualification/`: the final source/harness/Make/workflow snapshots, all HIA
  source inputs, actual ELF objects, shared objects, full native prelink inputs,
  outputs and scratch, every compiler-control source and native executable,
  exact legacy compiler outputs, and final reports.
- `development/`: complete earlier local qualification runs, bootstrap and
  focused diagnostic probes, including every retained failure below.
- `prior-draft/`: the previous workspace's separate borrowed-view authoring,
  bootstrap and smoke materials. These are historical inputs, not the authority
  for final qualification.
- `pinned-input-tools/`: the actual Core compiler, kernel producer artifacts and
  scalar profile artifacts consumed by the campaign, with their original
  qualification receipts.

`manifest.json.gz` hashes every archive member and the archive container.
`custody.json` records full member-by-member reread verification. The uncompressed
final report, bootstrap report and legacy report are preserved within the
archive and also supplied as separate gzip files. `summary.json` records the
exact source input identities and final counts; it does not replace the raw
execution observations.

The final qualification was invoked through the repository's
`test-native-hia-link-views` Make target with `--require-integration`. It froze
and reread its Makefile include, dedicated workflow, scoped document and
implementation dependencies. Runtime/compiler paths in the original receipts
are the paths actually used. Later changes require their own relevant checks.

## What executed

The 13 possible one-word/two-word argument packings that fill six integer
registers were compiled independently as caller/provider pairs. Their full
64-bit results were checked against weighted scalar values and independent view
lengths. Direct, explicit reborrow, repeated and three-object calls performed
real native copies and fills through a `(readbuf,mutbuf,mutbuf)` ABI. Other calls
cover shared read identities, zero parameters, void results, signed full-width
returns and the full u32 error bit pattern through a three-view call.

Read inputs had real read-only OS mappings. Mutation observations compared all
payload and accessible canary bytes; separate runs placed each logical end
against a `PROT_NONE` page, including zero-length views. No Python callback
performed the imported provider's work. The loaded complete machine text was
bound to the final ELF, and linked object bytes were allowed to differ only in
the exact declared rel32 fields.

A separate 29-case parser matrix includes a guarded valid bundle and precise
refusals for wrong output/scratch sizes, truncated inputs, excessive counts,
overflowing section/symbol/relocation offsets and corrupted metadata or unused
fields. Every input/output/scratch end touches a real `PROT_NONE` page; all
accessible canaries and refused output bytes remain unchanged. These malformed
ELF bytes are parser data and are never executed as provider code.

The native gate refused missing/duplicate providers, ordered type, arity,
result and effect mismatches, old scalar metadata and object cycles. Five
compiled controls bound native refusal to wrong contract/type/register-budget
metadata or incorrect relocation addend/call count. Two other controls retained
structural gate acceptance while deliberately breaking actual pointer/length
transport; their independently observed length results were wrong. The last
compiled control bypassed loan-call checks and incorrectly accepted suspended
mutable-parent and read/mutable same-root sources which the original compiler
refused. Those unsafe subjects were never executed.

## Preserved development failures

1. `development/views-qualification-r1/` stopped with `ENOSPC` while writing a
   compiler-control source. Its report is **FAIL**. Its output files were moved
   intact to a separate scratch filesystem; a new output directory was used for
   every subsequent run.
2. `development/views-qualification-r2/` stopped because the negative-control
   author's relocation-addend replacement matched two source locations. The
   replacement was narrowed to the imported-call relocation. The production
   compiler body and locked executable identity did not change.
3. `development/views-qualification-r3/` stopped because bypassing `loan_call`
   still left duplicated identical mutable SSA arguments rejected by the
   independent argument parser. This control had not isolated loan checking.
   The diagnostic preserved both observations, then the final campaign used
   suspended-parent and read/mutable-root subjects which specifically exercise
   the bypassed loan checks. The failed control was not counted as passing.

No source refusal, guard boundary, effect rule, compiler payload limit or
prelink acceptance expectation was relaxed to obtain the final result.

## Remaining premises

The external caller supplies valid accessible regions. Mutable view ranges must
be disjoint from all other live arguments. Public wrappers do not compare
arbitrary external numerical addresses; tracked source-root checks cannot prove
that two externally supplied ranges are disjoint. This campaign provides no
general ownership, compiler-correctness or hostile-object provenance proof.

The new interface is a prerequisite for independently linked VFS owners. A
combined kernel dispatcher, actual guest adoption, resource-lifecycle contracts
and Linux behavior qualification require separate evidence. See
[`docs/native-hia-borrowed-link.md`](../../docs/native-hia-borrowed-link.md)
for the source contract, exact ABI, native prelink API and reproduction commands.
