# Native wait4 options v2 and accounting reap

The explicit v2 composition connects the existing complete
`task_wait4_plan_v2.hepta` provider to the ordinary wait4/rusage step and the
accounting/reap owner. It admits all 64 subsets of the Linux low32 option mask
`0xe000000b` for the retained single-thread, ordinary SIGCHLD-child ledger.
Only the raw PID and raw options use low32 normalization. Registry epochs,
parent incarnation, accounting revision, counters and private provider return
codes remain complete u64 values.

## Fixed source graph

`author_task_accounting_reap_options_v2.py` verifies exact original hashes and
complete inverse derivations. The new step and outer caller change only their
own exported names and their renamed imported provider. Original v1 source,
ABI, source locks and native records remain separate historical results.
The builder constructs new source/ABI mappings without changing imported v1
module constants or relaxing any original pin.

The complete graph contains six whole objects, 20 ABI records, seven external
rel32 calls and 13 exports. The terminal-wait owner, rusage values provider and
accounting owner retain their complete original object export surfaces. Every
object is compiled twice with the same qualified disjoint compiler; the two
object byte streams must match. The native prelink gate admits sealed immutable
inputs before linking. The replay reader reconstructs the complete input bundle,
checks admission output/workspace bytes, all ABI fields, all exported text and
every declared relocation. It also checks the loaded complete text before and
after the actual calls.

All 13 complete export call graphs retain the fixed 65,536-byte stack policy:
three times the entry-inclusive static bound, plus 4,096 bytes. The production,
step-refusal and publisher-refusal graphs each satisfy this policy; their
maximum required stack is 49,888 bytes.

## Actual host campaign

The final 2027-01-01 campaign executes 4,160 calls: 4,124 ordinary calls to the production
graph, 24 calls to the two independently compiled full-width provider controls,
and 12 protected-page shape refusals to the production graph. These are actual
native function entries, with complete byte observations and guard envelopes;
model generation and saved replay add no target calls.

The independent byte oracle includes the retained accounting/resource cases and:

- 3,072 combinations: 64 option subsets, four ledger states, any/exact/unmatched
  PID selection, and four raw upper-word patterns.
- 192 clone-exclusion cases with a malformed accounting owner, maximum owner
  revision, or maximum ledger epoch and owner revision together.
- Four actual live/work allocation histories, each following clone exclusion,
  WALL consumption, stale replay, then a fresh request for the consumed ledger.
  The first, third and fourth entries leave the entire live owner unchanged.
  The WALL entry advances revision and ledger epoch once, merges CHILDREN once,
  preserves SELF and THREAD, and publishes the child's own rusage snapshot.
- Four additional retained histories where clone exclusion succeeds at the
  maximum accounting revision, then WALL reaches the publisher's `-EOVERFLOW`
  refusal. Private scratch may have consumed an event, but external live bytes
  and the previous public result remain unchanged.
- Full-width `2^32` provider statuses, illegal low32 option bits, unsupported
  process-group PID domains, `INT_MIN`, stale identities, counter wrapping,
  RSS maxima and original refusal ordering.

The histories reuse the same actual live/work addresses. Across the complete
campaign there are 58 retained root uses. Complete before/after roots, address
identities, canaries, loaded text identities, objects, compiler streams and
admission data are retained under
`validation/native-task-accounting-reap-options-v2-20270101`.

## Saved evidence and reproduction

The native runner is `tests/test_task_accounting_reap_v2.py`; the explicit build
support and byte models have matching v2 names. On the original execution host:

```sh
python3 -I -S -B tests/test_task_accounting_reap_v2.py \
  --verify-only /home/qian-qi/heptakernel-fdf862-reap-v2-r2/report.json
python3 -I -S -B tests/test_task_accounting_reap_saved_v2.py \
  --report /home/qian-qi/heptakernel-fdf862-reap-v2-r2/report.json \
  --output /path/to/new-saved-evidence
```

The saved-control driver forbids library loading and target/compiler process
execution. Only the identified `objdump` static decoder may execute. Its nine
negative controls alter a full-width status, public byte, retained address,
return record, entry count, object hash, clone-exclusion accounting byte,
clone-history address, or admission success code. The original source and
observation files must remain unchanged.

The first saved-control attempt hit its configured 60-second runtime limit;
that incomplete attempt is retained separately and receives no PASS credit.
The complete saved run uses the same frozen sources with a longer durable-job
runtime limit. The portable `verify_archive.py` checks every archived path,
size, mode and digest without extracting files or executing archived content.
It is archive integrity verification, not a new native campaign.

## Remaining integration boundary

This result qualifies ordinary supplied-byte buffers and a serialized owner
lifetime. It does not execute Linux wait4 syscalls, authenticate a current task,
acquire real exit events, add faultable user copyout, or change the default
runtime. The ledger still represents a single normal SIGCHLD child, not clone,
stopped/continued, multithreaded or process-group state. The option behavior is
bounded by that ledger contract. Full Linux acceptance remains HOLD.

The archive also retains the earlier successful native batch before four
test files lost one surplus terminal newline each. The HIA source and case
matrix did not change. Earlier and final batches contain 4,160 calls each;
their combined historical 8,320 calls are not additional final coverage.
