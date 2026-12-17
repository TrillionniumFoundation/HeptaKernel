# One ordinary source-model CI campaign for per-CPU slow-fold arithmetic

This source-only package stages one invocation of the frozen per-CPU fold bytearray campaign. It uses the original model17640 and preserves the existing CI process, byte-custody, archive and failure framework. No Python AST, fixture enumeration, HIA parsing or modeling, compiler, native entry or CI workflow was run while preparing it. The source-model result, actual counts, trace identities and future CI result remain unset.

## Exact subjects and prior source reviews

The only child is `tools/check_linux_percpu_counter_fold_source.py`, Git `ca17ac609dc193062e2bd3777a63704019a557fd`, 50,948 bytes. That original driver binds 24 dependencies and its own source, giving 25 model inputs totaling 574,672 bytes. It uses the unchanged original Python model `17640f77dd5ccaeb1a67042ca2006145cf1b286d` with its original 2,000,000-step and depth-32 bounds.

The HIA subject remains `src/linux_percpu_counter_fold.hepta`, Git `33a2d22c66ee75466e992dd2f8aa278023b9ebe7`, with ABI `77bb4ddcdea54d521fa13224f9e5acdbae75ca29`. It represents a closed slow-fold numeric postcondition over packed, ordinary buffers: exact 24-byte input and 16-byte output, low-32 signed extension for the captured local word, a modulo-64-bit sum, and a zero local output word. Rejected shapes have no payload reads or writes. The driver covers its original alias contract and complete guarded allocations.

The fixed independent driver review is `869feab74d9b8d7f3ccfa6d5d87ff411ded3b78f`, retained at `validation/linux-percpu-counter-fold-model-source-8180/independent-review.json`. The CI reads and verifies that whole raw review, its schema/status and its exact `candidate` identity before starting the child. Root's additional driver source review `9425ad39d6bef8407b03a18e9396ffcd150c8fea` is referenced as supporting history; it is not silently counted as an extra CI source snapshot.

The old batch and policy drivers and other HIA components inside the 24-input derivation inventory are retained source evidence. The new CI does not import or invoke them. The fixed ca17 child alone loads original17640 and models the single fold export.

## Minimal CI derivation

The staged runner is `tools/check_linux_percpu_counter_fold_source_ci.py.in`, Git `0bec83a46243f4983d9e2406058d912733a5993b`, 35,704 bytes. The staged workflow is `.github/workflows/linux-percpu-counter-fold-source-model.yml.in`, Git `f5d1b550b7e0c87b81892f2e478cf2e49532ee63`, 4,982 bytes.

Ten unique literal patches reverse the entire runner to the previously reviewed and successful original `1db5420b06615d4df2b93f64a8ee132ed6ccdd5a`. Eight unique workflow patches restore all of `c137d873903aa384190944c5e6f6fdeaac65a793`. The relation file includes every complete before/after text, both whole-file identities, and the ten unchanged complete I/O definitions.

The process function changes only its two component schema labels; reversing those labels recovers its complete original bytes. It still permits one Python child, no retry, an empty PATH, LC_ALL=C, PYTHONHASHSEED=0, and `-I -S -B`. It retains the 2,400-second child timeout, five-second progress polling, process termination/wait handling, complete stdout/stderr retention and original invocation observations. The workflow remains limited to the dedicated development branch and push event, with contents-read permission, pinned checkout/setup-python/upload actions, Python 3.12, a 45-minute job timeout and clean tracked-source checks.

All component changes are explicit: 25 model inputs, the peer review plus two CI source files, the ca17 schema and progress event, the exact three-function source inventory and three pre-entry alias refusals. The numeric case bound is the original ca17 maximum of 3,000. The collector additionally requires the child's live-CPU/lock, live-SMP/atomicity and real per-CPU-publication flags to remain false. It does not calculate a second numeric oracle or load the original HIA parser itself.

## Raw report and output contract

The child's report must have schema `heptakernel.linux-percpu-counter-fold-source-model.v1` and status `SOURCE_MODEL_NUMERIC_PASS`. The collector accepts an actual integer ordinary count from that original report only after checking all identities and artifacts. It requires attempts = ordinary returns + 3, source entries = ordinary returns, and three caller-contract refusals before entry.

The original parser observation must match 3 functions, 14 blocks, 69 statements, 5 internal call sites and zero imports. The collector checks the unchanged core identity/limits, all 25 input snapshots, full report, complete trace/index/plan/ledger identities, complete raw streams, progress counters, guards/transcript claims and original per-case receipt count. All model files remain byte-for-byte originals. The parent does not reserialize the child report, original trace or attempt ledger.

The source recipe was previously estimated, without enumeration, at 1,793 ordinary cases plus three aliases. That source-only cardinality is not used as an actual run result here. The new manifest deliberately keeps the actual result fields null. A future successful finite model remains separate from independent saved-data review, original compiler qualification and real runtime behavior.

The CI success archive is exactly 63 regular files:

| Original files | Count |
|---|---:|
| Model source snapshots | 25 |
| Model plan, complete gzip trace, attempt ledger and row index | 4 |
| Raw model report | 1 |
| CI input snapshots: 25 model inputs, peer review, runner and workflow | 28 |
| Complete child stdout and stderr | 2 |
| Invocation-start and invocation-result observations | 2 |
| Raw parent CI report | 1 |

There are 62 verified originals before the parent report is written. The original model subtree has 30 files, with 29 artifacts before its own report. All file modes remain 0600. The CI input catalog names all 28 exact sources, totaling 625,936 bytes, and the workflow's path filter matches this set.

## Complete custody and failure handling

The archive keeps the original limits: at most 96 regular members, 64 MiB per member, 128 MiB total archive data, and 24 MiB of complete encoded log exports. No limit was raised for this component. A future oversized result must fail while retaining available artifacts; the source package assumes no future compressed size.

Four raw exports are retained in both the artifact and bounded log transport: `evidence.tar.gz`, `archive-manifest.json`, `run/report.json` and `run/model/report.json`. The markers are `HEPTAKERNEL_PERCPU_COUNTER_FOLD_MODEL_FILE_V1` and `HEPTAKERNEL_PERCPU_COUNTER_FOLD_MODEL_PART_V1`, with 4,096 base64 characters per part. The archive schema is `heptakernel.linux-percpu-counter-fold-model-ci-archive.v1`.

The existing exclusive-create file helper, whole-byte and mode inventories, baseline-to-archive comparison, final source/stream/invocation reads and protected export closure remain intact. Unverified PASS cleanup runs before fallible secondary I/O. A partial export or final stdout failure cannot be promoted to a successful CI by the parent receipt alone. A completed successful official job and the complete exported raw evidence remain required.

One preparation-only generic text selector initially expected the driver's FROZEN map as a direct JSON literal. It refused before any new runner was generated. After reading the original source's exact `json.loads(r'''...''')` delimiter, the same raw JSON map was extracted and matched to the existing 24-input catalog. The source driver and all original inputs were unchanged; no AST or candidate code was executed. This observation is retained in the literal relation.

## Boundary

This is an ordinary numeric snapshot campaign. It acquires no protected live local counter, CPU identity, lock, migration/IRQ guard or atomic publication authority. It does not implement the fast path, threshold selection, CAS retry, per-CPU allocation, hotplug or real charge/uncharge flow. The packed zero output word does not authorize an eight-byte write to Linux's four-byte native local counter.

The `.in` files remain inactive until root integrates and independently reviews the complete source package. This delivery changes no refs and starts no workflow. Full Linux runtime acceptance remains HOLD.
