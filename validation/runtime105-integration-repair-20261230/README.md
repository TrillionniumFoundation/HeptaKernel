# Runtime105 integration repairs — 2026-12-30

The runtime105 composition incorrectly compared complete bootcall caller
dictionaries against runtime104. The larger boot observer moved retained caller
and provider addresses by 2992 bytes. Commit
ccbb6597fa519d0142fffbcb0dd1983fd3dbde09 fixes that comparison while preserving
original object identities, ABI, metadata, export offsets, call sites and target
names. The original final-image binders still check every byte and resolved call.

The runtime105 workflow also required the old production-kernel default even
after main adopted production-kernel-v2. Its extracted preparer now admits both
explicitly supported defaults and records two reversible Makefile edits. All
original guest, image, report and source checks remain. Both regression suites
run before the complete production build.

## Original observations retained here

- report.json and four stdout/stderr files record the post-environment-recovery
  run: 14 default-selection tests and 10 relocation tests passed; all 16 workflow
  shell blocks passed syntax checks. The actual Makefile was unchanged.
- real-elf-review.json records four complete original bootcall image bindings
  (runtime104/runtime105, ELF64/ELF32), two retention proofs and four rejected
  actual ELF byte corruptions. Both rel32 code bytes and bootcall metadata were
  changed in memory. All original reports and images were reread unchanged.

The original CI source is f707d6d959d1ba1a9314f52c7e8afb095a97bbd2, run
52883906285, artifact 18302351506. The ZIP is 69,804,459 bytes, SHA-256
372db64dc6957bbdf933d012af0d375f3faaf6abfcd6d0d90eb7d0039ebb95cf.
It retains the failed attempt, successful runtime104 and all original objects.
Copied report paths identify the original execution; their bytes were preserved.

Run the two tests with /usr/bin/python3 -I -S -B and
tests/test_hia_production_boot_v3_default.py, then
tests/test_disk_init_user_entry_relocation_v1.py. The independent ELF reader is
tests/replay_disk_init_user_entry_relocation_v1.py, accepting --source-root,
--archive-root (containing entry/) and a new --output path.

These tests invoked no new HIA compiler, native subject or guest. Complete
repaired runtime105 composition, four final-image stack proofs, the 24-case
guest matrix, independent saved replay and default adoption remain separate
execution gates. Full Linux acceptance remains HOLD.
