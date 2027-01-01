# HPET nanosecond Make/CI integration evidence

The three-file patch adds tools/hpet_epoch_ns_values_v1.mk, includes it from
tools/task_accounting_values_v1.mk, and adds one step to the existing
.github/workflows/native-task-accounting-values-v1.yml. The new step uses
the already restored Core and disjoint compilers. It does not restore or
replace a compiler, alter an old target, or add the new component as an
old aggregate's prerequisite.

Ten trigger paths comprise the six new module paths plus the four explicitly
pinned existing clocksource source/ABI contracts. A change to those existing
conversion contracts therefore exercises the new adapter's unchanged-pin
check. No old clocksource, CPU, HPET or frozen adapter source is changed.

The exact patch was checked and applied only in make-fixture. Its original
349 Make inputs were copied from root at observed commit
54d4d791f4afe45deedd3736158b4fccb9109500. Original paths and bytes/mode/SHA256
are recorded in patch-receipt.json; root was not modified.

Actual verification passed with exit 0 in 3.42166927 seconds:
- Three new Make dry-runs match the intended argument arrays exactly.
- All 17 existing accounting/identity/CPU target expansions are byte-identical
  in 34 before/after dry-runs.
- PyYAML loads the workflow; removing the one new step and ten paths exactly
  recovers the prior parsed workflow.
- The new CI shell block passes bash -n.
- Both Make saved-reader targets pass against the existing 436-call report.
- The saved record checker rejects all eight inconsistent copies, with zero
  target calls or target-library loads.
- Missing reports fail directly in both saved targets (exit 2 and
  FileNotFoundError), creating no output and no native-build fallback.
- A fresh AST read retains the saved reader's ctypes.CDLL refusal guard.
- All seven frozen sources, four original validation files, and four original
  preflight/native/saved directories keep their exact bytes and modes.

The 42 actual verification commands have complete stdout, stderr and exit
receipts under checks/. The two git apply commands also have complete
receipts. verification-command.json, verification-receipt.json and
verification-terminal.json record the real top-level execution.

The fixture has three source-directory symlinks described in
external-references.json. Archives never follow them or duplicate the whole
repository. The existing native archive is also excluded from this Make/CI
archive; delivery-whitelist.json identifies that already delivered artifact.

The original saved report remains bound to the original absolute source and
tool paths. This local integration verification made zero new native target
calls and zero guests. The patched hosted GitHub workflow is not claimed to
have executed by this verification.
