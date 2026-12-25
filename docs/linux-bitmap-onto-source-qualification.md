# Linux bitmap_onto SOURCE qualification

This checkpoint qualifies the frozen HIA implementation in `src/linux_bitmap_onto_v1.hepta` under the explicitly selected `onto-source-correctness-v1` interpreter profile. The two exports, `native_linux_bitmap_onto32_v1` and `native_linux_bitmap_onto64_v1`, implement the admitted 32-bit and 64-bit little-endian bitmap models against Linux commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`.

## Implementation and admitted domain

The HIA source is 16,266 bytes, with seven functions, 36 blocks and 210 instructions. Its source object is `f3eddbc1e782c42f0f5b6c829c954507850d9ff7`. Each export accepts one exclusively borrowed byte arena, three full unsigned 64-bit byte offsets, and a raw bit count. Only the bit count is normalized to its low 32 bits. The admitted arena is at most 16,384 bytes; each bitmap prefix is at most 4,096 bytes and the non-alias logical domain is at most 32,768 bits. Exact aliases and partial overlaps follow the source algorithm's ordered reads and writes after admission.

The frozen input set contains 78 files and 1,554,768 bytes: the HIA implementation, source interpreter, control suite, literal cases, locked Linux reference files, metadata and supporting documents. The count is an input inventory, not a count of HIA modules. Bundle `54f45984a2a0bbf331d63b7d3f40bf9381f29cfe` and manifest `c3abb9ad6af82ec2c22f76d15ed991b5bbe26b00` bind the complete set.

## Actual execution

The one actual SOURCE process completed successfully with 20 tests, zero errors, zero failures, exit code 0, 331 bytes of process stdout and zero bytes of process stderr. The root reader independently restored all five critical files and all 12 process files from their complete original captures: 192,502 bytes over 18 fixed-version pages. Their 328 capture checks passed. The frozen functional reader passed all 146 checks; the process reader passed 24 checks plus six additional bindings. Four original authority responses bind the complete directory, initial and final status, and full output stream. The actual PREP selection is explicitly reused from its qualified original capture.

All 78 source inputs retained their exact bytes and modes. Actual interpreter totals were 87 parses, 5,202 calls, 5,186 returns, 4,197,282 instructions, 666,298 blocks, 126,188 internal calls, 170,276 loads and 159,269 stores. The 16 controlled nonreturns retain their actual counter deltas, including any partial memory access.

| Raw stream | Reported rows |
| --- | ---: |
| Corpus | 3,984 |
| Literal goldens | 1,024 |
| Properties | 118 |
| Semantic mutants | 60 |
| Parser refusals | 33 |
| Admission and interpreter refusals | 196 |

The six raw streams total 40,494,573 bytes and 5,415 rows. Their 12 original before/after metadata responses agree with the SOURCE report. The subsequent [complete raw archive qualification](linux-bitmap-onto-raw-archive-qualification.md) captured all six compressed bodies and independently reconstructed every original byte, full digest, Git object identity, CRC and newline count. The 1,837,632 compressed bytes are preserved in nine actual binary objects; corpus and properties use ordered parts. The archive process read the existing SOURCE outputs without rerunning the suite.

## Performance and integration status

The selected correctness profile permits 524,288 instructions and 65,536 blocks per invocation. The original performance contract remains 65,536 instructions and 8,192 blocks. Its independently derived full-domain maxima for this frozen implementation are 385,103 instructions and 40,976 blocks, so that contract remains `BLOCKED`. Aggregate suite counters above and per-invocation maxima measure different quantities.

This checkpoint establishes source-level functional behavior within the admitted caller profile. Native compilation, kernel or guest execution, default-runtime integration, concurrency and full Linux acceptance remain open. Further optimization candidates are qualified separately before they can replace this tested source.

## Evidence and historical inputs

The [root result](../validation/native-linux-bitmap-onto-v1-20261223/source-r1/root-result.json), [root row map](../validation/native-linux-bitmap-onto-v1-20261223/source-r1/root-row-map.json), and [root final](../validation/native-linux-bitmap-onto-v1-20261223/source-r1/root-final.json) identify the exact source objects, static replay inputs, preparation records, process originals, reversible public projections and verification helpers. Original private runtime bindings are represented by reversible, identity-bound slots.

`docs/native-linux-bitmap-onto-v1.md` is an immutable authoring snapshot inside the executed 78-file bundle; its earlier unexecuted status records that point in time. This document records the subsequent actual SOURCE qualification without changing the frozen input bytes. The first unreferenced direct materialization of the functional result is retained in the diagnostic record and excluded from the public row map; the public result uses the verified reversible projection.

## Qualified repository CLI

The repository now provides `tools/run_linux_bitmap_onto_source_checks.py` and the standalone Make target `test-linux-bitmap-onto-source-correctness`. [The CLI guide](linux-bitmap-onto-source-cli.md) gives the exact direct and Make commands. A fresh direct Python invocation of the installed complete launcher passed all 20 original tests with zero errors and failures. The measured source counters match the original SOURCE run above. It copied and checked the exact 78 inputs before invoking the same audited suite; the isolated source snapshots remained unchanged through the suite.

The root verified 19 complete original files (269,445 bytes over 20 pages), 366 original capture checks, 38 entry-preparation checks, the unchanged 146-check SOURCE reader and 24 process checks. The entry record intentionally describes preparation as `PREPARED_NOT_YET_RUN`; the separately captured outer report and successful process establish completion. Original checkout observations cover the before/after-copy phase, while the suite's before/after snapshots cover its isolated copy.

The six fresh raw-file metadata observations and their before/after copies match the complete content identities of the existing archive: 40,494,573 bytes and 5,415 archived rows. The CLI checkpoint reuses those already preserved bytes through 73 explicit content-binding checks; it does not claim a second raw-body download or a second archive producer. The complete static result has 354 checks, including seventeen synthetic path/data negatives. Its exact Make inverse preserves the prior Bitremap and WeightAnd commands and standalone default-help target. Actual process qualification used the direct Python entry; the Make recipe is verified as fixed command wiring.

CLI evidence: [root result](../validation/linux-bitmap-onto-source-cli-v1/r1/root-result.json), [root row map](../validation/linux-bitmap-onto-source-cli-v1/r1/root-row-map.json), [root final](../validation/linux-bitmap-onto-source-cli-v1/r1/root-final.json). The required correctness profile and the unchanged blocked original-performance budget continue to apply.
