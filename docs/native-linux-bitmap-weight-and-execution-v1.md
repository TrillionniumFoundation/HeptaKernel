# Linux bitmap_weight_and ordinary native execution v1

The unchanged bounded WeightAnd HIA now has an ordinary native execution and saved-data replay qualification. The recorded campaign passed its original SOURCE checks, the new adapter controls, native compilation, 1760 real subject calls and 1760 saved-record checks.

The public HIA and original ABI remain byte-identical to the frozen 63-file source closure. This version adds an adapter, a private native entry, explicit complete-file derivations and a standalone Make target. The original ABI's historical `UNEXECUTED_H0_CANDIDATE` fields remain historical records; the new execution reports carry the subsequent qualification.

## Component contract

The exports are `native_linux_bitmap_weight_and32_v1` and `native_linux_bitmap_weight_and64_v1`. Both accept `(readbuf, u64, u64)`, use four physical System V argument words, and return a complete u64. Their effect mask is 10, with no imports and no mutable output.

The suffixes 32 and 64 select the bitmap word profile. Both functions were compiled and called as ordinary ELF64 native code.

One complete readonly capture represents both logical bitmap inputs. The left view begins at zero; the right view begins at the full unsigned 64-bit offset. Readonly overlap and exact alias are permitted. Only the bit-count carrier is normalized to its low 32 bits.

The admission order is preserved:

1. Reject a complete capture longer than 8192 bytes.
2. Return zero for a normalized zero bit count, without a load or right-offset/extent check.
3. Reject a positive normalized count above 32768.
4. Require the complete padded 32-bit or 64-bit word extent inside the capture.
5. Check the full right offset before subtracting it, then require the same complete word extent in the remaining capture.
6. Count the intersection within the logical bit domain. Preserve the entire captured root and both guards on every path.

For an admitted positive count, the result is a population count from zero through the logical bit count. Rejected bounded calls return the exact u64 encoding of -22. Malformed transport carriers are rejected by the adapter before a native call.

## Exact source derivation

The source manifest is `tests/fixtures/linux_bitmap_weight_and_native_v1/frozen-source63.json`: 63 files, 1969002 bytes, SHA-256 `3498d1b8c33fdea54306d6b36b81942fbc9406f598f60085befec7496b87764f`. It includes the original HIA, ABI, Linux lock, corpus, literal identifiers, models, SOURCE tests, complete inverse evidence and the 36 locked Linux files.

The adapter derives from the qualified readonly predicates adapter through 13 explicit replacement groups. The private entry derives from the qualified bitremap native runner through five replacement groups. Each group records complete input and output byte identities. Applying every inverse must recover the entire original parent file.

The private runner preserves the complete compiler, ELF, native loader, guarded-allocation, observation-validation and saved-replay functions. Its changes select WeightAnd, route the additional source pins and enable all eight byte alignments. The shared runner and prior components remain frozen.

The source author checks all 63 original byte/mode identities, both complete inverses, the retained complete functions and the GuardedRoot class. The new functional source set, including the Make entry and data tests, is part of the native build snapshot.

## Actual qualification

The authoritative ai395 campaign is `1a2bc63e6d5-49c7-787b`, completed with exit 0 and complete durable output. Its stages preserve separate reports and raw stdout/stderr.

| Stage | Actual result |
| --- | --- |
| Original SOURCE suite | 20 tests passed; all 63 source inputs unchanged |
| Original SOURCE execution | 5122 typed-interpreter calls, 5116 returns; six admitted fuel/checked-shift exceptions |
| Original source corpus | 220 ordered cases; 44 manual literal vectors; all source blocks visited |
| Source semantic and parser checks | 18 semantic mutants, 36 parser refusals, 160 Python/observer/pin refusals |
| New adapter suite | 16 tests passed; 1760 synthetic complete observations; 116 refusal controls |
| Native build | Two byte-identical subject compiles; one native admission-gate call; zero subject library loads during build |
| Native HOST | 1760 calls: 880 per export, all 220 cases at offsets 0 through 7 |
| Complete HOST comparison | 739232 root-and-guard bytes compared |
| Saved replay | 1760 records checked; zero new compilers, decoders, library loads or subject calls |
| Guest and default runtime | Zero guest boots; no default runtime integration claimed |

The SOURCE suite retains its original instruction and block budgets. Its counters and deliberate exceptions remain separate from the native call count.

The recorded SOURCE invocation is wrapped in a separate audit. It permits repository reads from the exact 63-file closure, restricts writes to fresh output, and refuses subprocess, native-load and network events. The audit source and complete open-event record are retained.

The native HOST run loads the admitted library once from sealed input. Its complete loaded text contains 16864 bytes, with SHA-256 `226868a3c43d050f05b8d4c66174456c18b6bb0409bf850a1af7726269ad4bd7`. Each observation preserves the original raw scalar words, complete captured bytes, real addresses, requested alignment, prefix and suffix guards, and complete before/after root bytes. The saved reader rechecks that complete record stream under its no-execution guard.

A local isolated preflight also passed the same 16 data tests on byte-identical new source before the remote campaign. It contributes no native execution credit. Its report and the temporary local storage failure are preserved as separate preparation evidence.

## Reports and entry

The original ai395 output is `production-config-recovery-v1/production-bitmap-weight-and-native-v1`.

| Report | SHA-256 |
| --- | --- |
| campaign.json | 76b2db162a203b1fb37b4c9209ad98f1496078701478b76f0880fda9d16c3585 |
| source20/report.json | 3971e82cb95cf683e74128323ed65474c03848dae3e0048e26d1877828ccde0d |
| adapter16/report.json | a7960880eb9a03af429eca07021e998bacbcd41efabce9638ed204a98be92477 |
| build/report.json | eaac15cee25896ca65455c7e51a8cc90f4885489cfda8fc5bf2f88c471852936 |
| host/report.json | 360b4960f329205729cc48c7138a7beab3efa523bdaad27654e92dffeb34fb0a |
| saved/report.json | ce86f00f7e22140a77f116460d7af93dd5f3c34c8390e8b041b3db8d5b6f6d1a |

The complete delivery is indexed under `validation/native-linux-bitmap-weight-and-execution-v1-20261228/`. It preserves reports' original absolute paths and all source and native observations in their original bytes.

Run a fresh standalone chain with qualified compiler paths:

```sh
make -f tools/linux_bitmap_weight_and_native_v1.mk \
  WEIGHT_AND_OUTPUT=/absolute/path/to/a/fresh/weight-and-run \
  WEIGHT_AND_CORE_COMPILER=/absolute/path/to/native-compiler-rebuilt-2 \
  WEIGHT_AND_DISJOINT_COMPILER_DIR=/absolute/path/to/qualified/disjoint \
  test-bitmap-weight-and-native
```

The dependency chain completes SOURCE and adapter checks before build, HOST and SAVED. Each output directory is fresh. The source author is independently callable through `tools/author_linux_bitmap_weight_and_native_v1.py --root CHECKOUT`.

This qualification establishes the bounded standalone component and its recorded native behavior. Kernel caller integration, broader Linux coverage and full Linux acceptance remain separate work; `full_linux_acceptance` stays `HOLD`.
