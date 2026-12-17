# Anonymous-map source outlining candidate

This candidate splits the original anonymous-map provider into a small dispatcher and two private functions. It preserves the public `native_disk_init_anon_map(readbuf, mutbuf, mutbuf) -> u32` interface, its `read,write,trap` effects, its original five helper functions, and the original request/reply/book format.

**Qualification: source only.** The frozen HIA was composed and compared as text in JavaScript. The delivery includes an unexecuted deterministic Python author. No Python AST parse, author process, HIA source-model call, compiler, linker, native entry, library load, guest entry or runtime replacement was performed for this candidate.

## Exact source relationship

The original source is Git blob `0d384efbc7d92e1ff6ffbcada1fb5be83343c2ce` (70,222 bytes). The candidate is `e2cf73ce9483e83217d7f3c8ba77aae2612fb275` (72,419 bytes). The byte mapping is `1b49635e4889f112f07cbac5fb66b90e2ee3b58f`.

The original public function has 74 blocks. The new dispatcher retains eight of them, the query function copies the 37-block admission closure, and the transition function copies its 31-block closure. The original `bad_request` block appears in all three closures, giving 76 copied occurrences. Two dispatcher call blocks and one transition entry block are new. The sole changed original terminator is the dispatcher branch at `phase`; reversing its two targets restores the original block exactly. There are no cross-function jumps.

The five original private helpers are byte-identical: `valid_book`, `read_req`, `read_state`, `write_word`, and `reply4`. The result has eight functions, 103 blocks, 494 typed-value statements, one unit-discard store statement, and 54 local call sites. Both new private functions take three views, or six machine argument words. No new import, subview or loan instruction is introduced.

## Existing root contract and the extra opcode read

The retained ABI, `compatibility/disk-init-anon-model-abi.json` at blob `7e36f80594a843249aa91c66693684a266c5a150`, already states:

> Stable resident request/reply/state roots with every mutable root physically disjoint from the others.

The dispatcher performs the original reply32, request-at-least8, state544 and book validation before the new call. A zero opcode enters the unchanged admission closure. A nonzero opcode enters the transition helper, which reads the same eight request bytes again and passes that value to the copied transition entry.

No buffer store or external call occurs between the two opcode reads. Under the original stable-root contract, the second value is equal, and the existing minimum-length check makes the read in bounds. The extra read avoids a seventh machine argument word. It does not add a stronger alias or concurrency condition.

The access trace is deliberately **not identical**: every valid-book nonzero-opcode route reaching `phase` performs eight additional octet reads at request offsets 0 through 7, including an out-of-range opcode that later refuses. A zero-opcode admission or an earlier shape/book refusal does not incur those reads. Private call journals also change. The source relation concerns the original return value and complete final request/reply/book bytes; it does not claim equality of every observable access event.

All original transition bounds, physical numeric checks, uniqueness checks, generation rules, partial mprotect behavior, refusal ordering and writes are copied. Numeric physical-frame validation still does not authenticate PMM ownership.

## Stack motivation and remaining obligations

The retained 96-object analysis measures a 12,296-byte caller debt in the original anonymous-map function. The frozen generator allocates function-wide SSA slots without reusing dead slots. Splitting the original 731 distinct SSA names into dispatcher49, query335 and transition370 is intended to reduce that one frame.

This is an uncompiled estimate. Applying the observed generator formula and unchanged helper bounds predicts a public component bound of 9,848 bytes, against the original 15,496. Only a fixed original compiler run, complete object binding and the unchanged stack Analyzer can establish the candidate machine bound.

Even that estimate does not close the full component budget. The retained `ac_owner_live` and `ac_owner_stage` branches still yield 24,128 bytes including the incoming call, or 76,480 bytes under the unchanged `3 * bound + 4096` policy. That exceeds the 65,536-byte reservation. Boot/frame/IRQ caller obligations and actual runtime installation remain open. Neither the policy nor the compiler/profile/allowlist is changed by this source delivery.

The public symbol is unchanged. Any later graph experiment must replace the original provider with exactly one candidate provider; it must not combine two definitions of that symbol.

## Deterministic author and planned ordinary source model

The author reads only the pinned original source, original ABI and structural mapping. It copies complete blocks, verifies the inverse mapping, preserves complete helper bytes, and checks the exact candidate digest. It does not generate the ABI or proof JSON, execute HIA, or launch external tools.

After a separate source review, its intended invocation is:

```sh
python3 -I -S -B tools/author_disk_init_anon_map_outlined.py --check
```

That invocation has **not** run in this delivery. The alternative `--output-directory FRESH` writes one reproduced HIA file to a fresh directory.

The model plan pins the unchanged source interpreter `17640f77dd5ccaeb1a67042ca2006145cf1b286d` and existing anonymous-map fixtures `8fb9d238776a1fb41c13445e990dffea1c3335b6`. A future driver should run original and candidate sources on separately allocated ordinary bytearrays, compare both to the existing independent set/ledger oracle, and preserve every root and guard before/after. The old native Campaign and build helper must not be imported. The admission fixture can be reused through a map-only Campaign; transition/history fixtures need an explicitly scoped map-only adaptation because the original publication path also invokes a shadow provider.

No model case count or model result is claimed here. The delivered plan and conditional source derivation are review inputs for that next step.
