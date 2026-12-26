# Explicit imports for future lifecycle campaigns

The accepted lifecycle r3 driver, source receipts and native observations stay
frozen. For new campaigns, use the additive entrypoint below. It assigns each
module to an explicit source path and includes its own source identity, plus
the selected dependencies, in the new campaign's source inventory.

~~~sh
python3 tools/run_x86_owner_lifecycle.py \
  --repository /absolute/HeptaKernel \
  --support-root /absolute/qualified-support-tree \
  --native-report /absolute/owner-native/report.json \
  --qemu-report /absolute/qemu-runtime/report.json \
  --output /absolute/new-lifecycle-run

python3 tools/run_x86_owner_lifecycle.py \
  --repository /absolute/HeptaKernel \
  --support-root /absolute/qualified-support-tree \
  --verify /absolute/new-lifecycle-run/report.json
~~~

The support root owns the original IRQ driver, its trace reader and the QEMU
runtime qualifier. The repository root owns the owner compiler/admission
readers, ELF parser and strict QMP protocol. The current lifecycle source tree
owns its plan and evidence reader. Nested loaders may change Python's search
path, but may not change any assigned module role. The additive entry loads
each role from its resolved file and checks the canonical module selection
again after the inherited loader returns.

An independent integration check copied the destination's complete tools,
tests and compatibility directories, then overlaid the lifecycle files.
Four fresh subprocesses exercised the original and additive entry with both
empty and previously populated import caches. The original loader selected
the requested support root in a fresh process. With the repository copy of
the IRQ driver already imported, it reused the wrong cached qualifier path;
the existing qualification source check would reject that selection. The
additive entry selected the requested paths in both conditions, including
the exact source pathname held by the genuine QEMU qualification report.

This check executed no compiler, native HIA subject or guest. Its receipt is
validation/owner-lifecycle-imports-20261226/report.json. The test script
tests/test_x86_owner_lifecycle_imports.py retains all four subprocess commands
and actual stdout/stderr. It deliberately verifies a warm-import failure in
the original loader; it does not change or weaken the original qualifier.

The additive entry verifies reports created through that entry. The frozen
r3 report retains its original absolute source and dependency paths and is
replayed through its retained original driver; it is not relabeled as a new
entrypoint run. A copied historical report is not a new native execution.
