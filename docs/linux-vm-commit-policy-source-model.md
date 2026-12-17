# Commit policy ordinary source campaign — unexecuted draft

The candidate driver is `tools/check_linux_vm_commit_policy_source.py`, frozen as `7ee499965b3cd57fc394a1210b7a4e6b98fad38d`. It is prepared for the two ordinary snapshot exports in source `11efcc3e6e56253c1996d1fbfa4c3f66c72429f5`. The HIA source has an independent source review; this driver still requires its own whole-source review and has not been parsed or executed in Python.

## Execution boundary

A future authorized run loads the complete, unchanged `17640f77dd5ccaeb1a67042ca2006145cf1b286d` Python source model from its already verified raw bytes. It uses that original parser and `Machine` with the original 2,000,000-step and depth32 ceilings. There is no interpreter extension, replacement validator, subclass, monkeypatch, event hook, compiler, linker, shared library, provider, guest or privileged entry.

Only `native_linux_vm_commit_limit_snapshot` and `native_linux_vm_enough_memory_snapshot` are entered. Ordinary roots are distinct allocated bytearrays containing the complete input/output payload plus32-byte prefix and suffix guards. Six separate alias attempts use fully allocated overlapping views; the existing caller-contract check must refuse before any HIA step. These refusals are counted separately from source entries and returns.

The fixture counter and capability/MM values are numeric examples. They do not authenticate real kernel state, perform per-CPU accounting, execute rollback or establish a live process/MM owner.

## Independent expected values and bytes

The integer oracle uses Python signed conversion, arithmetic modulo2^64, and direct `//100`. It does not interpret the HIA divider or call any private HIA function. It preserves the original int32 ratio/capability/policy conversions, unsigned GUESS comparison, strict signed comparison, equality refusal and unchanged rollback argument.

The draft enumerates at most6,000 ordinary cases, including all18 input fields' individual64-bit changes, quotient boundaries across the u64 range, representative complete remainder ranges, signed extremes, wrap, policy precedence, ignored fields and malformed lengths. The actual case count has deliberately not been supplied: the enumerator has not run.

The expected byte-access digest is reconstructed from the declared snapshot schedule. ALWAYS reads policy only. GUESS reads policy/pages/RAM/swap, then rereads pages on refusal. Strict mode reads the five limit words, capability, optional administrator reserve, MM presence, optional process reserve words, counter, then pages on refusal. Output bytes follow the independent numeric result. This checks the original model's access receipt without modifying `access_event`.

## Original evidence and failure handling

Every ordinary record retains complete before/after allocations, payloads, guards, output bytes, function status and the complete original model receipt in sequential gzip JSONL. A separate flushed ledger records attempts and actual returns/refusals. Per-row hashes and a whole decompressed hash bind the original transcript; saved records are then reread with only ordinary data checks.

All14 frozen inputs and the driver itself are copied and reread. A successful output would contain15 source snapshots, four other artifacts and its final report. Those are source-layout expectations, not observed files. The driver retains its current full observation until the trace row has been flushed, and preserves a failed-case observation on a mismatch or subsequent write error. It removes an unverified PASS receipt before attempting secondary failure output.

The prepared command is:

```sh
python -I -S -B tools/check_linux_vm_commit_policy_source.py \
  --root EXACT_SOURCE_ROOT \
  --output FRESH_SEPARATE_DIRECTORY
```

The command is documentation only. No invocation, fixture enumeration, model call or CI trigger occurred during this source preparation. A later actual receipt must remain separate from this draft and must report real attempts, completed entries/returns and pre-entry refusals.

The full-Linux acceptance state remains HOLD.

## Exception cleanup revision

Independent source reading found that two secondary cleanup handlers caught only `OSError` while their surrounding handlers caught `BaseException`. The final source protects these cleanup operations with `BaseException` as well, attaches partial-file cleanup errors to the original exception, and preserves report-cleanup errors in the failure receipt. The change is limited to `write_checked` and `main`; the frozen HIA/core, integer oracle, fixture enumeration, access checks and counters remain unchanged. Reversing the documented edits restores all original `b76c543a` bytes. No Python parsing, cleanup test or source-model execution was performed for this revision.
