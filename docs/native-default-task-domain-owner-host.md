# Ordinary domain-owner behavior qualification

Status: **HOST PASS for the exact source and ordinary allocations below.**
[Run 49466881393](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49466881393),
job `152277380803`, completed successfully for source
`7bedef715b77498803e8db47192e0faf4ca9eaa2`. It observed 2381 attempted and
returned calls: 93 domain_init, 2137 domain_check and 151 pair_check. The 232
root reuses retained 4681 real allocations. Data-only replay checked all
111648256 payload bytes and 1257728 guard bytes with zero additional calls.
The complete original API replies, job log and receipt are retained in
`validation/default-task-domain-owner-behavior-7bedef71/`. Runtime and physical
qualification remain false; full Linux acceptance remains HOLD.

The runner is specific to the new
versioned task-domain owner. Its literal object SHA-256 is
`7f33a01e310bb1f9134031e96f47b923c20e9998069d8ab776f65efb58e6eb40`,
observed in the complete compile-only result for source
`71a480faabc40c264c9827be5b1fec5b4566fadf`,
[run 49459443231](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49459443231),
job `152252584727`. Original API replies, the entire job log and its static
receipt are retained in `validation/default-task-domain-owner-compile-71a480fa/`.
The owner result above comes from this subject's completed native journal;
its model inventory and the separate paired-pool result have their own scope.

## Subject and complete graph

Source: `src/default_task_domain_owner.hepta`, SHA-256
`7121037875a7b47c404ffe57af41a2dbcea64f8a76039646035ca8804cb01415`.
ABI: `compatibility/default-task-domain-owner-abi.json`, SHA-256
`cdc3fab84cb8bf0ff27f1d9eea3b0fe7fa2b0c9ceec8098651b66f0780680971`.

| Entry | Export | Ordinary logical roots | Mutability |
| --- | --- | --- | --- |
| domain_init | native_default_task_domain_owner_init | 16384, 4640 bytes | Domain read-only; owner writable |
| domain_check | native_default_task_domain_owner_check | 16384, 4640 bytes | Both read-only |
| pair_check | native_default_task_pair_owner_check | 49408, 4640, 4640 bytes | All read-only |

The graph contains one complete object, three ABI records, three exports and
zero external imports or relocations. The first two entries use four ABI
register words; pair_check uses six. Return values retain every u64 bit.

The unchanged strict builder reproduces the original five compiler producers,
then compiles this entire HIA source twice with an empty PATH. Both complete
object streams must be byte-identical. The original cap24 native gate admits
the graph. That gate retains its original native loader and execution; the
subsequent subject link and complete static qualification do not load or call
the subject.

All three complete export graphs must satisfy the existing standalone bound
`3 * (8 + C) + 4096 <= 65536`. Eight bytes account for the call return address.
The reservation, capacity multiple and reserve remain unchanged. This proof
does not replace the later complete image call-graph proof.

## Independent model and real allocations

The independent byte/set oracle and all cases are described in
`docs/native-default-task-domain-owner-model.md`. The oracle does not interpret
HIA or load native providers. Case construction additionally imports two
explicit source dependencies:

- `tests/default_task_pool_pair_oracle.py`
- `tests/default_task_pool_pair_cases.py`

Fixture setup creates ordinary record data. These model calls are not new
native entries, instrumented provider imports or physical allocations.

The design has 2381 calls: 93 domain_init, 2137 domain_check and 151 pair_check.
Its 4913 root arguments include 232 reuses, requiring 4681 distinct actual
allocations. The runner checks these counts against completed journals and
the regenerated inventory. It never assigns designed totals to a partial run.

Every root owns its complete declared storage, an extra data tail, and two
64-byte guards. Even rejected shape cases have sufficient real storage for
their supplied lengths. Metadata addresses remain integers and are never
dereferenced as physical addresses.

A root ID maps to one continuously live allocation for the whole campaign.
Reuse must retain the original address, full extent and previous actual
output. Model predictions never reset an allocation. Pair checks reuse the
original owner allocations and reorder only argument references.

## Workflow and original evidence

The workflow is
`.github/workflows/native-default-task-domain-owner-behavior.yml`.
Both its push prefix and job condition select
`codex/hia-task-domain-owner-behavior-*`. Permissions are read-only;
concurrency does not cancel an earlier run.

All six original compile workflow blocks remain unchanged: environment and
checkout, clean HEAD, source/tool preflight, five producers, double compilation,
and the complete same-HEAD static receipt. Ordinary preparation precedes the
producers. Subject calls occur only after that complete static receipt passes.

1. Preparation saves the seed, independent inventory, full source copies and
   identities. It builds and loads no subject and records zero native and
   guest entries.
2. Strict qualification retains the original complete object, gate response,
   both compiler outputs, full linked text and all three stack bounds.
3. The runner rereads that report and requires the literal object identity.
   It loads the admitted shared object from a sealed Linux memfd with seals
   15, binds all three export addresses to one load base, and compares every
   loaded text byte before, between and after calls. Machine code is unchanged.
4. Before each call it journals all guarded inputs, root IDs, actual ranges,
   logical lengths and the attempted-call boundary. It saves the actual u64
   return and all guarded outputs before applying semantic assertions.
5. The independent oracle checks complete actual bytes. Both read-only entries,
   every refusal, all allocation tails and guards must remain unchanged.
   Initialization must produce exactly the expected metadata and book header.
6. Data-only replay verifies every recorded return, buffer, guard, allocation
   identity and retained-root transition. It does not load a subject or append
   native calls.
7. The final workflow binds current and saved sources to Git blobs at the
   exact executing HEAD, rereads all compiler, command and output artifacts,
   and requires a clean checkout before and after qualification.

Full-u64 returns are recorded as canonical decimal strings and exact
eight-byte little-endian hex. Neither 32-bit truncation nor a floating-point
representation substitutes for the observed native value.

A failure retains attempted and completed counters, the latest recorded
phase, actual returns already obtained, full journaled data, command logs
and partial output identities. An interrupted call receives no invented
return value. Artifacts are uploaded for success and failure. A subsequent
fix must preserve the original failure and qualify its own source.

## Qualification boundary

A complete passing run can establish the ordinary record semantics tested for
this exact source, original allocation reuse, full native text binding and
standalone stack bounds. Protected domain provenance, unique live ownership,
physical allocator authority, atomic publication, scheduling, VM compatibility,
paging activation, task identity, usercopy, wait4, fork, resource reclamation
and guest behavior remain unqualified.

The 29 accepted opaque-provenance cases delimit this consumer's structural
predicate. They do not authenticate altered boot records, memory maps,
module reservations or first-fit order. Production requires the original
paired-pool initialization/validation and a protected immutable domain.

Future full-image reservations remain boot 65536, fault 16384, syscall 262144
and IRQ 262144 bytes. Each full graph requires its own unchanged factor/reserve
proof. The new harness performs no physical-memory access, privileged subject
operation, task activation, intentional fault, inaccessible-pointer probe or
machine-code modification. Full Linux acceptance remains **HOLD**.
