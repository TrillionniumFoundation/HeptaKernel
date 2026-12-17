# Captured per-CPU sum: original source-model campaign

This package prepares a finite ordinary-bytearray campaign for the frozen captured-sum HIA at `e28872288d33fec8e39065e8949f563e14586c33`. It has not been AST-parsed, enumerated or run. All actual case, trace, model-report and compiler-result slots remain empty.

The candidate driver is `tools/check_linux_percpu_counter_sum_source.py`, Git `184b9bd32ad4343f103474485833dc3b8ec57ec9` (63921 bytes). Eleven complete literal replacements derive it from the reviewed counter-read driver `07d3ba97b118ee5e5527a475d13b1b05acf84aaa`. Reversing those replacements reconstructs all original bytes. Seventeen complete generic definitions are identical to both that driver and the original fold driver `ca17ac609dc193062e2bd3777a63704019a557fd`, including the original verified-byte core loader, file I/O, guarded-buffer construction and access hashing.

## Frozen source and future executable scope

The campaign fixes 25 dependencies totaling 589,931 bytes. Each dependency was retrieved from Git and checked against its complete length, SHA256 and Git identity. They include all 21 files of the sum source package, root's independent source review `5dd03f5aad19a71bcde4ca589b5eb709c572935a`, the whole original `17640f77dd5ccaeb1a67042ca2006145cf1b286d` Python model, and the unchanged read/fold campaign baselines.

A future reviewed invocation loads only the whole verified original 17640 module bytes. Its original parser checks this one frozen HIA source and its original `Machine.call_export` executes the two public source-model entries. No subclass, hook, profiler, operation replacement or new interpreter is added. The original limits remain 2,000,000 steps per call, call depth 32, source bytes 1,048,576, 128 functions, 1,536 blocks and 8,192 statements. The campaign limits remain 3,000 ordinary cases, 64 MiB of raw trace and 65,536 bytes per saved row.

The two modeled exports are:

| Export | Output rule |
| --- | --- |
| `native_linux_percpu_counter_sum_smp_snapshot` | Preserve the complete final modulo64 sum pattern |
| `native_linux_percpu_counter_sum_positive_smp_snapshot` | Interpret that final pattern as signed64, then clamp a negative result to zero |

Each admitted input is `8 + 8*N` bytes: a signed64 global pattern followed by (N) eight-byte local carriers. Only the low32 bits of each local carrier contribute, interpreted as signed32. The output is exactly eight bytes. Status 1 rejects malformed shape before any payload read or store; status 0 writes the complete output after all admitted input bytes have been read.

The existing UP sum and UP-positive identity projection remains in the earlier read component. This driver does not add or invoke a duplicate UP body.

## Independent arithmetic

The oracle uses ordinary unbounded Python integers:

1. Interpret the captured global pattern as signed64.
2. Interpret each carrier's low32 bits as signed32 and apply Python's integer `sum`.
3. Add the global value and apply one final modulo (2^{64}).
4. For the positive-SMP export only, interpret that final pattern as signed64 and apply `max(final_signed, 0)`.

This differs structurally from dispatching the HIA's per-local unsigned casts, conditional extension and wrap-add instructions. Intermediate negative totals are preserved. High32 carrier bits never enter the oracle's arithmetic, but their original bytes are still part of the complete read schedule and guard comparisons.

Every successful case separately records whether all unbounded C-style signed64 intermediate sums are representable. A result outside that domain checks the HIA's explicit modulo extension; it does not establish how the original C build treats signed overflow. The report retains `C_signed_overflow_equivalence = OPEN_OUTSIDE_REPRESENTABLE_INTERMEDIATES`.

## Finite fixture plan

Static cardinality arithmetic gives 1,014 ordinary cases per export: 866 admitted shapes and 148 shape refusals. The two exports therefore plan 2,028 ordinary entries, plus six caller-contract alias attempts. These are source-plan counts, not observed executions.

The recipe includes empty local lists, one-local signed boundaries, high32 padding variants, walking global and carrier bits, ordered cancellation, intermediate-negative/final-nonnegative sequences, final-negative sums, deterministic full-width lists, and different initial output contents. Lengths include (N=0,1,2,3,4,7,8,15,16,31,32,63,64,127,128,255,256). Invalid lengths cover missing global bytes, unaligned packets, wrong output extents, and one-or-both-wrong input/output pairs.

The largest synthetic packet is 2,056 bytes. That bound belongs to this finite campaign only. The frozen HIA source and ABI retain every fully backed aligned input length of at least eight bytes, with no component-specific maximum CPU count.

The six alias cases are the two exports crossed with same-start, one-byte-tail and one-byte-head overlaps. Each uses a complete 24-byte admitted packet and an eight-byte output inside an allocated 256-byte array. The unchanged original caller contract must reject them before any HIA entry, with every original receipt counter and access hash still empty and the entire allocation unchanged.

## Exact original receipts

The driver checks the complete function, block, branch and operation dictionaries produced by the original model. Its expected access digest is derived from the original input bytes at ascending absolute guarded positions, followed by all eight expected output bytes. It also checks every original byte-read/write count and complete written-position list.

Let (N) be the number of local carriers, (M) the number whose low32 signed value is negative, and (C) be one only if the positive-SMP export clamps its final sum. Manual accounting of the unchanged model's tick locations gives:

| Path | Original model steps | Maximum call depth |
| --- | ---: | ---: |
| Shape refusal | 18 | 1 |
| Sum success | (303 + 154N + 4M) | 3 |
| Positive-SMP success | (307 + 154N + 4M + 3C) | 3 |

The read helper contributes 139 ticks per complete word; the write helper contributes 131. The private aggregate's own contribution is (12 + 15N + 4M). The sum public function contributes 21, and its positive counterpart contributes (25 + 3C).

For the sum path, complete function entries total (N+4), block entries total (43+22N+M), and instructions total (213+109N+2M). These reproduce the original relation:

`steps = function entries + 2 * block entries + operation count`.

The source plan's maximum finite-case bound is 40,758 steps, below the unchanged two-million-step limit. No actual step count has been observed. The driver checks the full dictionaries, including the absence of zero-count paths, rather than relying only on the scalar step formula.

## Complete evidence and failure behavior

There are 26 model source inputs once the driver itself is included. A successful future output contains their 26 original-byte snapshots plus `case-inventory.json`, `cases.jsonl.gz`, `attempt-ledger.jsonl`, `trace-record-index.json` and the raw `report.json`: 31 regular files, 30 before the final report.

Each saved row includes complete before/after allocations, input/output payloads and guards, expected output and read order, the C-domain flag, and the untouched original model receipt. A pure-data readback of those saved rows recomputes the integer oracle and receipt relations without another HIA call. It verifies the original attempt ledger and full raw row identities. Completed progress is printed every fifty ordinary returns.

The original cleanup order is retained. Any unverified PASS is removed before fallible secondary inventory and failure-file work. When available, a failed in-flight case preserves its full allocations and original receipt. Original sources, their saved copies, the case inventory, row index and final artifact identities are reread before the final raw report is accepted.

## Limits of the claim

These are synthetic captured values and ordinary output buffers. They do not authenticate the actual `cpu_online_mask OR cpu_dying_mask`, CPU identity, capture order, counter lifetime, original raw-spinlock/IRQ protocol, migration or hotplug state. Bytewise reads do not implement live atomic s32/s64 loads or establish a simultaneous snapshot across CPUs. A zero-local numerical packet does not claim that an actual SMP CPU set can be empty.

The campaign performs no live counter update, local reset, publication, configuration selection or `vm_memory_committed` invocation. No compiler, linker, provider, prelink, library, native subject or guest execution is part of it. Source-only preparation does not start the original model either. Full Linux/runtime qualification remains **HOLD**.
