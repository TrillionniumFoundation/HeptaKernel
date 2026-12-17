# Ordinary source-model campaign for per-CPU counter read snapshots

## Frozen source-only package

This campaign source targets only frozen `src/linux_percpu_counter_read.hepta`, Git blob `194197f3b1a5be924c018c2ea7ea2894670f3e2c`. It preserves the released ordinary views ABI and does not alter the HIA, helpers, profile, compiler, validators or current consumers.

The driver is `tools/check_linux_percpu_counter_read_source.py`, Git blob `07d3ba97b118ee5e5527a475d13b1b05acf84aaa`, 54,095 bytes, SHA256 `03021b72050d691bd4f7da84844527a1aeb13d8b67754c3df35e296e54267afe`. This package was prepared through full source reads, ordinary text replacement, JSON construction and byte hashing only. No AST, fixture enumeration, HIA parser, model, compiler, linker, native entry, library, provider, guest or CI was run.

The future entry point remains `--root ROOT --output FRESH_DIRECTORY`. Execution requires a separate root decision after independent review. This package does not create or activate a workflow.

## Two projections preserve the configuration distinction

Both exports accept an ordinary readbuf of eight bytes and a separate mutbuf of eight bytes, returning a private u32 status. The data result is the complete little-endian output word.

| Export | Captured signed count | Output |
| --- | --- | --- |
| `native_linux_percpu_counter_read_snapshot` | Any signed64 bit pattern | Preserve every input bit |
| `native_linux_percpu_counter_read_positive_smp_snapshot` | Nonnegative | Preserve every input bit |
| `native_linux_percpu_counter_read_positive_smp_snapshot` | Negative | Write the complete zero word |

Identity covers both original `percpu_counter_read` configurations and `percpu_counter_read_positive` under UP. In particular, negative UP input patterns are retained. A comment that a real UP count should not be negative does not add a clamp or an input refusal to the original function.

Only the SMP-positive export applies the clamp. The independent Python oracle first interprets the entire unsigned word as signed64, computes `max(count_signed, 0)` for that export, and encodes the result modulo2^64. It does not invoke a HIA helper or reproduce the HIA's unsigned comparison dispatch. Identity passes the signed value through the same representation conversion, retaining all64 bits.

For example, the bit pattern for -1 stays all ones through identity and becomes zero through SMP-positive. The S64_MIN pattern also stays unchanged through identity and becomes zero through SMP-positive. These projections do not add, negate or take an absolute value, so the add_batch component's separate wrapped-absolute target-equivalence question is not reused here.

The fixed configuration map is checked explicitly against all four original roles. Its `configuration_observed` flag remains false. Selecting a numeric export does not authenticate the real kernel configuration or its caller.

## Finite recipe; no observed counts yet

The same recipe is applied to both exports. The following counts come from the literal loop dimensions in the frozen source. They have not been obtained by enumerating or executing the recipe.

| Phase | Cases per export |
| --- | ---: |
| Fixed boundary and pattern baselines | 18 |
| Walking one bits | 64 |
| Walking zero bits | 64 |
| Neighbors around0,2^31,2^32,2^63 and2^64−1 | 25 |
| Independent high32/low32 patterns | 64 |
| Eight byte lanes, six byte values, two fills | 96 |
| Explicit negative preserve-or-clamp examples | 10 |
| Complete output overwrite under four poisons | 16 |
| Deterministic full-width mixed words | 128 |
| Wrong input lengths | 19 |
| Wrong output lengths | 18 |
| Paired shapes with one or both lengths wrong | 6 |
| Wrong shape before signed projection | 12 |
| **Ordinary total per export** | **540** |

The static ordinary total is1,080: 970 declared success-shape cases and110 declared shape refusals. Six separately recorded pre-entry alias attempts bring the planned attempt total to1,086. These numbers are source requirements and planning arithmetic, not actual model results.

The input-length recipe covers0..16,32,64 and256, excluding the admitted length8. The output-length recipe covers0..16,32 and64, also excluding8. Paired cases are (0,0), (7,8), (8,0), (9,7), (8,9) and (16,16). The ordinary buffers are allocated in full, including every declared malformed length.

Each export has three alias cases: same start, a one-byte overlap at the tail and a one-byte overlap at the head. They use a complete256-byte Python allocation. The input span is[64,72); output spans are[64,72),[71,79) and[57,65). The unchanged original model must reject these through its caller contract before HIA entry, with zero steps and no accesses. These refusals are not returned HIA status codes or native alias observations.

## Exact shape, access and complete byte preservation

When either root length differs from8, the only expected result is private status1. The source reads no payload bytes and writes nothing; all input, output and guard bytes must remain exact.

On status0, the expected access stream consists of eight input reads at relative offsets0..7, followed by eight output writes at offsets0..7. The digest uses the original model's exact event convention and actual byte values. The whole original input allocation is compared before and after. Output is compared against the complete expected eight-byte word, including when it initially contains zero, all ones or another poison pattern.

Each ordinary root has a32-byte prefix and suffix guard. Every saved row contains full before/after allocation hex, full payload hex, guard hex, identities and the unchanged original model receipt. The code does not replace the model's access event method, subclass the model, monkeypatch its operations or attach a profiler.

## Receipt algebra derived from frozen source

The fixed model core `17640f77dd5ccaeb1a67042ca2006145cf1b286d` adds one step for function entry, one for block entry, one for each body operation, and one for the terminator. Consequently:

`steps = function_entries + 2 × block_entries + body_operations`.

The original read helper takes139 steps: one function entry,19 block entries and100 body operations. The original write helper takes131 steps: one function entry,19 block entries and92 body operations. Each helper visits its loop nine times and its byte body eight times.

| Public path | Function entries | Block entries | Body operations | Steps | Maximum depth |
| --- | ---: | ---: | ---: | ---: | ---: |
| Either shape refusal | 1 | 2 | 8 | 13 | 1 |
| Identity success | 3 | 40 | 203 | 286 | 2 |
| SMP-positive, nonnegative | 3 | 41 | 206 | 291 | 2 |
| SMP-positive, negative | 3 | 42 | 207 | 294 | 2 |

The driver checks all function, block, branch and operation counters, as well as this conservation equation and the exact access digest. The positive path adds its publish block and signed-test comparison; the negative path adds its negative block and zero constant. No inferred execution count is substituted for a saved receipt.

These step values were derived by reading the frozen HIA and original core. They remain unobserved until a separately authorized run. A mismatch fails the future campaign and retains its original evidence.

## Original model and evidence behavior retained

The driver is a minimal literal derivation from reviewed add_batch driver `a2cc6067424a9c5b299002a22133f69cc2dea5bf`. Eleven complete replacements—one header and ten function definitions—reverse to every byte of that baseline. Seventeen complete definitions remain byte-for-byte unchanged, including the bounded file/JSON helpers, guard allocation, exact access digest, signed and wire conversion helpers, and the original verified-bytes loader.

The model core is not changed. The loader hashes and executes the same complete original Python bytes without loading a cached project module. Only the original core parses and interprets HIA; this campaign introduces no HIA parser, interpreter, operator or validator.

The limits remain MAX_CASES3000,2,000,000 steps, depth32,64 MiB raw trace and65,536 bytes per saved row. Original source/parser limits also remain fixed. A future run calls only the two declared public exports; private export calls are zero.

There are18 frozen dependencies totaling295,242 bytes, plus the new driver, for19 model inputs totaling349,337 bytes. All15 original source-package materials, the exact independent source review, original17640 core and entire a2cc baseline are retained. The expected output contains those19 input copies, the original case inventory, full compressed trace, complete attempt ledger, trace-row identity index and raw report:24 regular files.

The trace is reread as complete original row bytes, then independently rechecked against the numeric oracle, roots, guard allocations and exact receipts. The attempt ledger must match every start, return or pre-entry refusal in order. No model entry occurs during this saved-data readback. All source and artifact bytes are reread before the final report.

Failure handling preserves observed counts, completed rows, any in-flight full allocations and original receipt, partial artifacts and original error information. An unverified PASS is removed before fallible secondary IO. The original guarded report writing and cleanup behavior is retained; source-only preparation does not manufacture any of these outputs.

## Qualification that remains absent

A future `SOURCE_MODEL_NUMERIC_PASS` would establish only the finite ordinary source-model observations recorded by this campaign. The report explicitly leaves false:

- Actual READ_ONCE or atomic live capture qualification.
- Count producer, CPU/lock, task/MM lifetime or configuration authentication.
- Correct live caller selection of the export.
- Live SMP, IRQ, migration or publication qualification.
- Any real counter update or vm_committed_as publication.

The snapshots do not sum local per-CPU contributions, synchronize CPUs, fold counts or implement `vm_memory_committed`. Ordinary bytearray writes are not live atomic stores. The original HIA effect checks, native object qualification and active runtime obligations remain separate. Full Linux acceptance remains **HOLD**.
