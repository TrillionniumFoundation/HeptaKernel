# Coupled CPU clock and accounting transaction: original native evidence

The HIA `native_task_cpu_clock_account_v1` stages both CPU128 and accounting328
and publishes them only after the whole clock-step and CPU/accounting
publication providers both return the full 64-bit value zero. Every nonzero
return preserves both public owners. The unchanged providers and their full
dependencies form seven complete objects, twelve exports, nineteen ABI records
and seven external relocations.

## Actual results

- 653 native calls: 627 ordinary cases, 22 retained calls across two histories,
  and four controlled post-store provider refusals.
- 646 calls to the new transaction and seven original-provider support calls.
  The latter comprise five initializer attempts (three successful original
  initializations and two refused reinitializations) and two original
  accounting resource publications.
- 649 calls on the production graph and four on separately identified
  nonproduction control graphs.
- An 11,744-byte entry-inclusive complete graph bound, requiring 39,328 bytes
  under the unchanged `3x + 4096` stack policy, within 65,536 bytes.
- Strict saved replay passed and all 26 saved-record corruptions were refused.
  Saved modes made zero new target calls and zero target library loads.
- Independent review checked all 653 raw observations, all 109 source inputs,
  all twelve exported stack graphs and the linked image using a separate ELF
  parser. It found 290 successes and 363 refusals. The reviewer imported none of
  the new author, oracle, builder or observation reader.

The first retained history actually invokes the original clock, CPU and
accounting initializers. CPU initialization targets the public prefix and
accounting initialization targets offset 128 of the same retained 1880-byte
allocation. The observer captures actual argument addresses, subview offsets,
all allocation bytes and guards. The host never replaces either owner during
the history. The second history explicitly begins with supplied canonical
owners near maximum revisions.

The native cases include successful private CPU advancement followed by
accounting refusal, retry with both unchanged public revisions, accounting
revision exhaustion after staged CPU revision reaches maximum, final EXITED
publication, complete CHILDREN/non-CPU preservation, repeated samples, stale
packets, raw-cycle/count reversal inside one floored nanosecond, unsigned time
values at and above `2^63`, and canonical but initially unsynchronized owners.
The four controls return nonzero full-width values after original private
stores, including `2^32` whose low 32 bits are zero.

## Corrected source qualification

The first native campaign r1 passed its recorded calls but its source snapshot
omitted nine files actually read by the original clock/converter validation.
The import path could also read existing repository bytecode caches: Python's
`-B` disables cache writes, not reads. That initial delivery is retained as
**incomplete source qualification** and is not used as the final qualified run.

The unpublished builder now includes both complete transitive provider PIN
sets. An audit hook installed before local imports refuses any unbound actual
repository read. Fresh empty cache prefixes and disabled bytecode writes force
source imports; existing repository bytecode inputs are refused. R2 rebuilt
and executed the complete campaign with 109 declared and observed source
files. All seven production object byte strings and the final ELF are exactly
equal to r1. The HIA and ABI are unchanged.

An independent actual-open trace observed all 109 sources and zero repository
bytecode reads. Ten source-closure controls passed: omitting each of the nine
previously missing dependencies was rejected, and a real additional unbound
README read was rejected. These are separate source gate checks, with zero
new target calls or target library loads. The original independent review
script was copied byte-for-byte and rerun on r2 using only new CLI paths and a
fresh empty cache prefix; its semantic model was unchanged.

R1's original native evidence, review, saved checks, initially incomplete
archive and closure findings are included separately. There were 653 observed
calls in each attempt, 1,306 across both; the qualified results above describe
r2's 653 calls. No old report or raw observation was rewritten.

## Evidence archive

`complete-originals.tar.xz` retains the complete successful native campaign,
the exact 109 source inputs and their source-tree originals, all complete
objects and linked images, compile stdout/stderr, prelink admission receipts,
raw observation journal, before/after loaded text, original compiler bytes and
qualification inputs, actual native and saved-check command logs, saved-check
results, source-closure gate checks, preserved r1 findings and independent-review
script/report/stdout/stderr. The packaging
script is included too.

`archive-members.json` binds every member's original bytes, SHA256 and mode.
The finished archive was reopened and every member compared against both that
manifest and its original file. Absolute original paths are represented below
`original/`; recorded report paths are unchanged. This is an original-evidence
readback, without a claim of new execution on another machine. The delivery
base is remote main `6bc2e23949f8f6cb25965bbd4ed050f923016274`; exact provider
source byte identities remain authoritative.

The contract, qualification boundary and strict replay commands are in
`docs/native-task-cpu-clock-account-v1.md`. The final two copies require caller
serialization and are neither a hardware atomic commit nor arbitrary-fault
rollback. Canonical accounting counters can initially exceed CPU totals;
publication then overwrites them. Unconditional accounting monotonicity is not
claimed. Hardware/sample freshness, trusted current identity, actual phase
hooks, signed Linux timeval acceptance, guest execution, runtime adoption and
full Linux acceptance remain separate requirements.
