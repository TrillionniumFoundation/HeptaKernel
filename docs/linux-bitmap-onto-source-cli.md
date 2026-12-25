# Reproducing the Onto source checks

Use this entry to run the frozen twenty Onto source checks with the explicit `onto-source-correctness-v1` profile. The profile permits 524,288 interpreted instructions and 65,536 visited blocks for the same complete input domain.

The original `original-performance` contract remains 65,536 instructions and 8,192 blocks and remains **BLOCKED**. This command does not establish compiler, native, guest, default-runtime, or original-performance qualification. Current qualification evidence and its scope are maintained separately in [the Onto source qualification record](linux-bitmap-onto-source-qualification.md).

## Explicit command

From a checkout containing the exact frozen 78 Onto files, choose a new absolute output path outside that checkout:

```sh
make -f tools/linux_bitmap_source.mk test-linux-bitmap-onto-source-correctness \
  BITMAP_SOURCE_ROOT="$PWD" \
  BITMAP_SOURCE_OUTPUT=/absolute/path/to/new-onto-source-run
```

The direct Python interface is:

```sh
python3 -I -S -B tools/run_linux_bitmap_onto_source_checks.py \
  --root /absolute/path/to/HeptaKernel \
  --output /absolute/path/to/new-onto-source-run \
  --profile onto-source-correctness-v1
```

The `--profile` argument is required and accepts only the correctness profile shown above. There is no fuel override. The launcher rejects an existing output directory, a relative or noncanonical path, an output inside the checkout, and a checkout inside the output directory. Run without Python optimization; the `-I -S -B` flags are required.

The standalone Make file retains its help target as the default and is not included by the root Makefile. Its existing Bitremap adapter and WeightAnd targets retain their original commands. The Bitremap launcher and all default module budgets remain unchanged.

## What the command does

Before importing project modules, the entry verifies the complete original public selection template and all 78 source identities, including the shared compiler lock. It inspects the original Onto test class as source text, then copies exactly those inputs into a fresh private source tree beneath the output directory. Source bytes and modes are checked before and after copying.

The entry writes its selection and input manifest, binds their complete hashes, then calls the audited Onto source main once. That main imports the four frozen modules, runs the original twenty methods once, and records the six existing observation lists. The audit hook, complete-root checks, ordered memory events, source snapshots, and independent integer checks retain the frozen auditor behavior.

This is a new invocation with its own result. A pre-existing published success does not substitute for its complete reports. Failed runs retain their available evidence; rerunning requires a different fresh output path chosen explicitly by the caller.

## Output layout

Paths below are relative to the supplied output directory:

| Path | Meaning |
| --- | --- |
| `entry.json` | Entry preparation, exact input identities, explicit profile, and output location |
| `linux-bitmap-onto-v1-source-r1/HeptaKernel/` | Exact isolated copy of the 78 original source files |
| `linux-bitmap-onto-v1-source-r1/review-r1/selection.json` | Selection constructed from the complete frozen template |
| `linux-bitmap-onto-v1-source-r1/preparation-r1/inputs.json` | Complete input identity map |
| `linux-bitmap-onto-v1-source-r1/source-controls-r1/report.json` | Outer result for this invocation |
| `linux-bitmap-onto-v1-source-r1/source-controls-r1/suite/report.json` | Original unittest result serialized by the outer runner |
| `linux-bitmap-onto-v1-source-r1/source-controls-r1/stdout.txt` and `stderr.txt` | Complete inner output and twenty method outcomes |
| `linux-bitmap-onto-v1-source-r1/source-controls-r1/suite/*.jsonl` | Corpus, goldens, properties, mutants, parser refusals, and refusals |

The expected success census is 20 tests, 78 unchanged sources, four project modules, and six streams with 3,984 / 1,024 / 118 / 60 / 33 / 196 records. Those are required expectations, not a substitute for a measured result. The sixty returned variants comprise 32 semantic mutants and 28 primitive-conformance cases. Sixteen controlled nonreturns include the original-performance failures; their actual counter deltas are retained without reconstructing failed contexts.

The frozen author snapshot at `docs/native-linux-bitmap-onto-v1.md` remains part of the unchanged 78-source identity set. This CLI guide and the qualification record are separate files.
