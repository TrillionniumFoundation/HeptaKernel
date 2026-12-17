# add_batch plan/retry: finite ordinary source-model campaign

## Current qualification

This package implements a source-only Python campaign for the two frozen ordinary HIA snapshots in `src/linux_percpu_counter_add_batch.hepta`. The driver has not been parsed with Python AST, imported, used to enumerate fixtures, or executed. It has not run the original HIA parser or source model. No compiler, linker, native subject, library, provider, guest, CI run or ref update is part of this delivery.

The frozen HIA remains Git blob `eac465e7da9c0ec804cbb77770ebc1e69dabf91a`. Its ABI is `ab16fa0a3c08e52c821df4b54dadccc92eae6dd6`; the source relationship is `4f34030e52f0ef42b7eb89baed5c15d6452748ae`. The independent source review is `a268cd20b69fd3c01b6bbf797f585bef8790025f`. The HIA, ABI, original helpers, compiler profile and source-model core are unchanged.

The new driver is `tools/check_linux_percpu_counter_add_batch_source.py`, Git blob `a2cc6067424a9c5b299002a22133f69cc2dea5bf`, 59,071 bytes, SHA256 `e77d90e049885a1a98ee944adc072c950cb144ded8f604ddc91f8f352906ba92`. The source-only state file keeps actual fixture, model, saved-data and compiler receipts absent. A successful future ordinary source-model result would qualify only the finite interpreted observations.

## Exact derivation and fixed inputs

The campaign derives from the entire original fold driver `ca17ac609dc193062e2bd3777a63704019a557fd` (50,948 bytes). Eleven complete literal replacements produce this candidate. Applying their inverses in reverse order recovers every original byte. The full before/after strings, identities and unique-replacement observations are retained in `validation/linux-percpu-counter-add-batch-source-model-8180/literal-relation.json`.

Seventeen complete top-level definitions remain byte-identical: checked reads and writes, JSON and inventory handling, numeric word packing, deterministic payload patterns, guarded storage, complete allocation records, access-event hashing, and the verified-byte original-core loader. The modified trace and ledger functions retain their original preservation and replay structure while naming the two new exports, their exact shapes, and the planning receipt fields. The main failure handling still removes an unverified PASS before fallible secondary operations, preserves the inflight case when possible, and records all actual counters rather than guessing missing returns.

The catalog binds 22 existing dependency paths totaling 393,689 bytes. They comprise the four component files, all 15 original source references, the original17640 core, the independent source review and the ca17 baseline driver. The executing candidate is the 23rd source input. Each of these 22 dependency blobs has been independently retrieved in full and checked against byte length, SHA256 and Git blob identity during this source preparation.

A future invocation has the fixed interface:

`python3 -I -S -B tools/check_linux_percpu_counter_add_batch_source.py --root SOURCE_ROOT --output FRESH_OUTPUT`

This command is documentation, not a command run by this package. The future driver verifies its own exact location under the source root, checks every fixed dependency, and saves each original source byte sequence. It loads only the entire already verified original core `17640f77dd5ccaeb1a67042ca2006145cf1b286d`, directly from those same bytes. It does not import a potentially stale project bytecode cache, subclass the machine, replace an operation, introduce a profiler hook, or create a second HIA parser or validator.

The original limits remain 2,000,000 steps per model call and call depth32. The finite inventory cap remains 3,000, the decompressed trace cap64 MiB, and the saved-line cap65,536 bytes. None is raised.

## Wire contracts and independent numeric oracle

| Export | Readonly record | Mutable output | Success read order | Result |
|---|---:|---:|---|---|
| `native_linux_percpu_counter_add_batch_plan_snapshot` | 24 bytes | 40 bytes | Words at0,8,16 | u32 status |
| `native_linux_percpu_counter_add_batch_retry_snapshot` | 32 bytes | 40 bytes | Words at0,8,16,24 | u32 status |

Both retain four machine argument words and the original read/write/trap effects. The authored metadata expectation is exactly two HIALVW01 records in672 bytes, ordered as above, with parameter codes6/7, result3, effects14, contract1 and no imports or external calls. These are authored expectations; this driver does not manufacture an observed native object.

Each successful snapshot overwrites all five output words: numeric route, complete cursor, complete sum, zero-extended expected low32 and zero-extended desired low32. The ordinary status0 means that this record was written. It does not report a successful or attempted native CAS.

The independent Python oracle uses unbounded signed integers followed by explicit width projections:

1. Plan preserves every bit of the supplied cursor.
2. Retry constructs `floor(old / 2^32) * 2^32 + (fresh mod 2^32)`. The two halves do not overlap. It does not freshly sign-extend the observed low32.
3. The sum is the signed64 interpretation of the cursor plus the signed64 amount, reduced modulo2^64.
4. The magnitude is the mathematical absolute value of that signed sum, reduced modulo2^64 and interpreted as signed64.
5. The batch is the signed32 interpretation of only its low32. The route is1 exactly when the signed magnitude is at least that signed batch.
6. Expected and desired CAS operands are the unsigned low32 of the cursor and sum, packed into full wire words.

The oracle uses arithmetic division/remainders and signed integer comparison rather than reproducing HIA dispatch or its XOR comparison implementation. Shape errors are handled before unpacking: any wrong public input or output length returns status1, with no byte read or write and the entire output preserved.

The original-C comparison boundary remains explicit. The pinned Linux `lib/percpu_counter.c` and x86 size4 `percpu_try_cmpxchg_op` establish the source relation and low-half update. The declared wrapping rule at signed overflow and `abs(S64_MIN)` is not a proof of emitted original-C code. In particular, `S64_MIN` remains the negative bit pattern after wrapping negation and therefore selects route0 under this declared signed comparison. This campaign must continue to report `actual_C_abs_MIN_equivalence=false` and `actual_C_signed_overflow_equivalence=false`; it adds no numeric refusal to Linux.

The exact pinned source and macro evidence are retained in the original component's 15 reference files. See `docs/linux-percpu-counter-add-batch.md` and its source relationship for the fixed `gregkh/linux` commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`.

## Finite recipe, not observed calls

The following cardinalities are arithmetic on literal loop lengths only. The Python fixture recipe has not been enumerated.

| Recipe family | Planned ordinary cases |
|---|---:|
| Plan and retry named baselines | 28 |
| Positive batch threshold neighbors, both sum signs and placements | 120 |
| Every bit in every input word | 448 |
| Plan full64 cursor/amount/batch boundaries | 384 |
| Retry high-half/observed/amount/batch boundaries | 480 |
| Initial cursor shaped by signed32-to-signed64 conversion | 120 |
| Ignored batch upper32 bits | 408 |
| Ignored retry observation upper32 bits | 204 |
| Preserved old cursor upper32 bits | 102 |
| Deterministic mixed full-width records | 256 |
| Complete output overwrite patterns | 6 |
| Input shape refusals | 84 |
| Output shape refusals | 98 |
| Both shapes wrong | 8 |
| Shape refusal before unusual numeric content | 18 |
| **Planned ordinary total** | **2,764** |

The plan portion has1,211 ordinary cases and retry has1,553. Each has104 shape refusals in the recipe; the other2,556 records have the admitted public shape. These numbers remain plans until a real run enumerates and completes the inventory.

The cases separate initially sign-extended local32-shaped values from arbitrary full64 cursors. The latter are defined numeric inputs, not claims of reachable real loop states. Other families cover negative batch, `S32_MIN/MAX`, `S64_MIN/MAX`, wrapped sums, threshold equality and neighbors, batch high bits, observed high bits, and retained cursor high bits.

Three named baseline fixtures make the retry direction concrete. Plan baseline13 supplies `(cursor10, amount1, batch32)` and projects route0. Retry baseline4 uses the same old state with fresh low11, producing sum12 and route0. Retry baseline5 supplies fresh low31, producing sum32 and route1. These are conditional numeric fixtures. No live failed CAS event or persistent CPU-local transition is manufactured.

There are additionally six pre-entry alias attempts: same start, one-byte overlap at the input tail, and one-byte overlap at the input head for each export. All storage is fully allocated. The unchanged core must reject these overlapping mutable views before any HIA entry or access. They are not HIA returns.

## Receipt algebra and byte preservation

Every ordinary case uses separate guarded bytearray allocations. The complete readonly input and output allocations, including both guards, are retained before and after the call. The independent expected output is compared against every byte. Shape refusal must preserve all bytes.

Access expectations are hashed byte by byte in source order. A successful plan has24 reads before40 writes; a successful retry has32 reads before40 writes. All five output words are written on either numeric route. The saved receipt must match the complete function-entry, block-entry and branch maps, bounded byte-helper loops, operation checks and the full access digest.

The unchanged original model counts one step per function entry, block entry, body operation and block terminator. For the frozen source:

| Outcome | Function entries | Block entries | Body operations | Steps | Maximum depth |
|---|---:|---:|---:|---|---:|
| Shape refusal | 1 | 2 | 8 | 13 | 1 |
| Plan success | 10 | 161 | `801 + 2b + 2s` | `1133 + 2b + 2s` | 3 |
| Retry success | 11 | 180 | `908 + 2b + 2s` | `1279 + 2b + 2s` | 3 |

Here `b` indicates a negative signed32 batch and `s` a negative wrapped signed64 sum. These are source-derived expected formulas, not measured model counts. Each success visits exactly one batch sign branch, one sum sign branch and one threshold branch. Plan and retry execute9 and10 local calls respectively; the source contains14 static local call sites across its five functions and24 blocks.

The driver preserves a complete attempt ledger, the original per-call receipts and full before/after allocations in bounded gzip JSON lines. It keeps identities for every original line, then rereads the complete saved trace and ledger without further HIA calls. The saved replay checks roots, guards, output, receipt algebra and the exact ledger bytes. It does not count replay as another model campaign.

A complete successful future output has28 regular files:23 exact source snapshots, `case-inventory.json`, `cases.jsonl.gz`, `trace-record-index.json`, `attempt-ledger.jsonl`, and the final `report.json`. Failures may retain partial artifacts and an inflight failure record. The model report's schema is `heptakernel.linux-percpu-counter-add-batch-source-model.v1`; its successful status would be `SOURCE_MODEL_NUMERIC_PASS`. Actual invocation counters are filled only by the original model calls and refusals.

## What remains separate

The model does not authenticate the current CPU, a real initial local read, a real failed CAS, lock/IRQ state, migration, protected rereads, or actual counter memory. Numeric route0 is only a plan for a separate local32 CAS. Numeric route1 requires the original protected slow handling and a fresh local observation; it does not call the frozen fold leaf.

No global count or counter allocation is written. Packed40-byte outputs are ordinary records, not atomic kernel publication or permission to perform an eight-byte store into a four-byte local counter. Original compiler/effect qualification, native behavior, original-C overflow/MIN equivalence, and live synchronization remain independent gates.

The source-only package is ready for independent source review. Any future AST, recipe, original17640 run or compiler qualification must be separately authorized and recorded with its actual original outputs. No CI workflow is added or activated here.
