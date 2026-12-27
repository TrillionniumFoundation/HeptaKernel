# Complete entry-stack controls for fault-controls runtime102

The candidate's syscall and fault stack proofs now have explicit consumer
adapters for the complete original negative-control cohorts. The adapters select
the real 102-object fault-controls report, run its complete verifier and the
unchanged original101 verifier on their respective images, then exercise copied
candidate images. The candidate is never wrapped in an original101 report.

## Preserved controls and the migrated capture path

| Cohort | Controls | Source and execution scope |
| --- | ---: | --- |
| Syscall/exit stack | 57 | The entire original mutation section is unchanged. It exercises setup, callback arguments, entry debt, terminal dispatch, native stack bounds, recursion/indirect transfers, object inventory, image permissions, policy and explicit profile refusal. |
| Fault stack, unchanged mutations | 32 | Original trap-stub, GPR, direction, capture/publisher argument, terminal, ELF, symbol, capacity and publisher controls run against the new image and its actual fault checker. |
| Fault capture, migrated controls | 8 | The four assembly CRx reads and four assembly pushes were removed by the HIA capture migration. Their counterparts alter the actual four native CRx reads or omit both native dword stores for the corresponding register. Each changed complete helper is rejected against its qualified original native object. |
| Total | 97 | Static copied-image control invocations. |

The eight migrated cases retain an explicit `mapping` field and record
`original_assembly_mutation_executed=false` and
`native_helper_executed=false`. The complete actual helper object has no
relocations. Its text is compared to both loaded image forms; the copied image
and loaded-native hashes are refreshed before the check. The control tests the
complete provider binding, independently of those refreshed hashes. It does
not execute a changed privileged instruction or claim a new runtime value
observation.

The candidate's additional native capture peak participates in the unchanged
fault-stack margin calculation. The existing separate six-control
`disk_init_fault_controls_image_stack_controls.py` campaign keeps its own
attribution and is not counted in these 97 cases.

## Complete source derivation

The two original test files remain unchanged. Their whole-file identities are:

| Original file | SHA-256 |
| --- | --- |
| `tests/test_disk_init_syscall_exit_stack.py` | `b219e6f4ca8acd5709950dda8d96210677cf2b1da672af15738b4c159cfadc89` |
| `tests/test_disk_init_fault_stack.py` | `8fd04da196f9fbbfc4fd921bb09abe046a090aec32294203c3bce0acf973fc33` |

`tools/disk_init_fault_controls_entry_stack_support.py` requires these complete
bytes before making exact replacements for candidate admission, distinct
report schemas, absolute source inventories, source-snapshot destinations and
the capture-path migration. Every replacement has a unique checked match;
applying all inverses must recover the whole original byte string. The output
retains both complete derived sources and every before/after replacement.

The derived test modules keep the real original checker imports. Only the
fault cohort explicitly selects the already-qualified additive fault checker.
The original checker functions and original source files are not modified.
Reports distinguish execution of derived control bodies from execution of the
original command-line mains and Make recipes.

## Execute and independently replay

The original report, native objects, images, sources and tools must remain
available at their retained paths. Each new producer output must be absent.

```sh
python3 -I -S -B tests/test_disk_init_fault_controls_entry_stack.py
python3 -I -S -B tests/test_host_disk_init_fault_controls_entry_stack.py \
  --runtime-report /absolute/fault-controls-runtime102/report.json \
  --output /absolute/new-entry-stack-controls
python3 -I -S -B tests/test_host_disk_init_fault_controls_entry_stack.py \
  --verify-report /absolute/new-entry-stack-controls/report.json
```

The producer verifies the complete candidate before and after both cohorts.
The independent saved-result verifier selects and verifies that same candidate,
regenerates both complete cohorts in a fresh temporary directory, and compares
every retained output file. Binary bytes compare directly. JSON compares after
rebinding only the fresh output-directory prefix and output-dependent receipt
hashes; every such receipt is reread, and every referenced output file is
separately compared. New, missing, changed or extra files fail verification.
The original corpus is reread after replay and remains unchanged.

Both phases record zero guest boots, native subject calls, HIA compilations,
privileged host calls and altered-image executions. This closes static-control
integration obligations for this specific graph; complete runtime qualification,
default promotion and whole-Linux acceptance remain separate gates.

The local derivation and replay-integrity suite has ten tests. They include
complete source inverses, preservation of the full syscall mutation section,
explicit migration coverage, source drift, absolute-path snapshot containment,
changed payloads with fresh hashes, changed outcomes, stale receipts and
changed artifact inventories.

## Actual execution and saved replay: 2026-12-27

The first producer and a separate-process saved replay both passed on ai395.
The actual candidate report SHA-256 is
`8bec5cefee810a03fb96619c7c43de76366b5c72c32eed1b5c5faba357102c5e`;
the selected candidate image is
`11bcfd4b7e908ce15a429b989cee1015092aed7ed351976cc4da4a9be83399ee`.
The producer ran 57 syscall controls and 40 adapted fault controls. The replay
regenerated all 97 and compared all 1,180 cohort files, totaling 518,527,803
bytes, with the original saved outputs. Both durable processes exited zero,
with complete logs and no timeout or output truncation.

The complete produced corpus is retained in
`validation/runtime102-entry-stack-20261227/raw/entry-stack-producer-r1.tar.xz`.
Its 1,185 archive members retain all control images, objects, policies,
source snapshots, derived sources, reports and the executing adapter sources.
No changed image was discarded. The 1,633,600-byte archive has SHA-256
`c5a9fedb634c105c77de9e6850c3c35bed3244bc25d95cc2c2ae8619b3384829`.
Its inventory, member bytes and modes were verified remotely against the
original files and independently after transfer to the publication checkout.
Compiler installations and external candidate/baseline build dependencies are
still required at their retained paths for a full independent execution.

The associated evidence directory contains process receipts, raw replay logs,
the exact replay command and a compact report. It attributes 89 unchanged
original mutation bodies and eight explicit native provenance counterparts;
it grants no additional guest boot, native execution, default-profile or
whole-Linux acceptance credit.
