# Reproducible CPL3 terminal preparation

The new command prepares the original syscall-start, syscall Capture, and initial IRET terminals with explicit Kernel and Capture compiler directories. It is a build command. It does not execute privileged subject code or start a guest.

Run it in a fresh isolated Python process with assertions enabled. The supported flags are `-I -S -B`; optimized or non-isolated invocation is refused. The output directory must be new and outside both compiler directories. The command creates its own private mode-0700 temporary directory before importing the repository helpers. An already initialized conflicting tempfile cache is intentionally refused.

## Commands

Create a private work directory, choose existing compiler directories that pass the repository's original qualification functions, then run:

```bash
python3 -I -S -B tools/prepare_ext2_dir_owned_count_budget_cpl3.py \
  --kernel-compiler-dir "$TOOLS/kernel" \
  --capture-compiler-dir "$TOOLS/capture" \
  --output "$WORK/entry"
```

The original CPL3 graph builder already has a command-line entry point. Use that existing command with the new entry report and a private TMPDIR:

```bash
mkdir -m 700 "$WORK/graph-tmp"
TMPDIR="$WORK/graph-tmp" python3 -I -S -B \
  tests/ext2_dir_owned_count_budget_cpl3_build.py \
  --core-compiler "$TOOLS/core/native-compiler-rebuilt-2" \
  --views-compiler-dir "$TOOLS/views" \
  --kernel-compiler-dir "$TOOLS/kernel" \
  --disjoint-compiler-dir "$TOOLS/disjoint" \
  --user-views-compiler-dir "$TOOLS/user-views" \
  --entry-report "$WORK/entry/report.json" \
  --output "$WORK/graph"
```

The entry command performs ten new HIA compiler invocations: six in the original syscall-start builder and two each for Capture and IRET. The graph command then performs twenty-four new invocations for twelve providers/caller objects and uses the three newly prepared entry objects, yielding fifteen object records. The ten entry compilations belong to this same new campaign.

Run the seven source/refusal controls separately:

```bash
python3 -I -S -B tests/test_ext2_dir_owned_count_budget_preparation.py \
  --output "$WORK/preparation-controls"
```

## Preserved validation

The preparation derives from the original 3,153-byte executed script, Git blob `95938adc08815040446ea5abad911961e5a82ed2`, SHA-256 `bb1a4a967c9ba59f86d0f15e87e69f344ef9dc5ab03b7d1ef7c637019f127157`. The terminal compilation function changes only the compiler-directory expression. Its two compilations, byte equality, ELF check, objcopy rename, full native binding, and receipts remain unchanged. An AST control checks this complete function equivalence.

The official Capture qualifier, syscall-start builder, and original entry-object reader run unchanged. The existing graph CLI retains its original Core/Views/Kernel/Disjoint/User-view qualifiers and complete graph verifier. The compiler subprocess environment stays exactly `PATH=''`; Python and the original helpers use the private temporary directory.

A successful preparation snapshots and rereads the declared source union, retains all original compiler outputs/statuses and binding reports, and calls the original entry reader before publishing its final PASS report. Failed qualification retains the traceback and complete available artifacts. If the original syscall-start builder fails after starting but before producing its successful report, its exact partial invocation count remains unknown; it is not invented as six. Existing output is never replaced.

## Recorded fresh execution

The archived campaign completed seven controls, ten entry compilations, and twenty-four graph compilations. Both compilation commands exited zero with complete stdout and empty stderr. A separate process called the original entry reader and graph verifier again, reread all 241 declared preparation inputs, and performed zero new compiler/native/guest executions.

A separate read-only reconciliation followed the original R2 native report's exact graph receipt. All fifteen raw objects and all fifteen linked/renamed objects matched complete bytes. All thirty corresponding text comparisons also matched. The original guest results are not counted again.

The private source tree contains 319 frozen CPL3 inputs, five additional published original-supervisor dependencies retained by the original preparation import, and the two new code files. These 326 copied files are distinct from the 241 declared inputs used by this preparation. The five additional originals were compared byte-for-byte against commit `6e72520d961cd7fd4e40eecb4ec39eb15489368d`.

The raw package retains the original commands, durable process responses, refusal outputs, source snapshots, compiler qualification directories, objects, complete reports, saved readback, and byte reconciliation. An initial metadata-inspection script's KeyError is retained separately from the successful build and its corrected inspection. No new guest boot, privileged subject execution, default runtime adoption, or full Linux acceptance is claimed by this preparation campaign.
