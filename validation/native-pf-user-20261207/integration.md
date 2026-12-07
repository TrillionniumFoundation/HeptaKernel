# Published PFE01 integration

The original nineteen-file archival package remains unchanged. Its
`source-versions.json` and `summary.json` describe the state at archival time:
the full PFE01 campaign was complete, and the later PFE02 diagnostic had only
one executed PC case. The original `artifacts.json` indexes that archival
package. The files described below are subsequent integration receipts.

`published-source-selection.json` records the exact restoration of the PFE01
fixture and checker from their retained archive members. Both PFE02 source
versions remain in the same archive, with their single actual execution.
No production HIA entry, callback, compiler overlay, lock, guard or architectural
expectation changed. All 29 source inputs of the completed PFE01 campaign match
the published files. Selecting an already executed source version adds no
execution credit.

The root independently reads every archive member through the portable
`readback.py`, then `root-review.py` adds direct ELF parsing and byte-record
checks without importing the campaign oracle. Twenty-four linked images bind
each native object's complete text to both ELF64 and the ELF32 Multiboot image.
All 48 PFE01 raw streams bind the exact process, frame, trace and observation
hashes. Callback records preserve raw176; successful publications bind the
separate selected160, unchanged return RIP, retained RF, complete old/candidate
tables and the complete zero-page snapshot. Actual selected-register probes
retain their explicit exception to unchanged GPR values.

Thirty normal/refusal checks and sixteen detected compiler controls are kept
separate in `root-review.json`. The two reserved-PTE architectural FAIL records
remain failures despite an orderly process exit. They do not acquire positive
or refusal qualification credit. The missing PFE02 four-level walk evidence
for that experiment remains missing.

The released compiler's three native executable generations and its candidate
source are checked against the release lock. The development compiler used for
the executed PFE01 campaign is byte-identical. The existing native VM publisher
is retained completely with only the declared function-name mapping.

`main-make-expansion.json` and `.txt` document post-execution integration of
`bootstrap-hia-pf-user` and `test-native-pf-user`. This is a dry run, with zero
new compiler/guest executions. The new workflow has 44 trigger paths covering
40 distinct execution/bootstrap/source-comparison dependencies and pins the
actual QEMU executable. No remote CI success is inferred from local evidence.

Reproduce the archive and binary readback without executing a compiler or VM:

```sh
python3 validation/native-pf-user-20261207/root-review.py
```

The optional `--check-live` also validates the exact published source versions
and workflow dependency coverage. Future integration changes should preserve
the historical receipts and should receive their own execution records.

The fixed two-page, one-BSP, mapped-stack profile remains bounded. Full Linux
acceptance is **HOLD**.
