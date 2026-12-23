# Clocksource limits in the ordinary native component runner

This candidate adds `clocksource_limits` to the supplied-value component registry. It preserves the fifteen existing component definitions, their corpus routes, the static admission implementation, and the complete build/load/observation/replay functions from main `fa60cc9400081690ac08be9fe62fb8de261cf90a`.

The independent leaf and adapter already have separate source evidence. The original leaf's 26 controls and the adapter's 14 controls are not counted as new execution by this integration. This candidate first requires its own bounded shared-source regression. Ordinary compilation and subject execution remain unperformed by this candidate until a separately reviewed build or automatic CI cohort supplies those records.

## Three interfaces

| Export | Typed parameters | Flattened words | Result / effects |
| --- | --- | ---: | --- |
| native_linux_clocksource_max_adjustment_v1 | u64 | 1 | raw u64 / trap |
| native_linux_clocksource_max_raw_delta_v1 | u64 | 1 | raw u64 / trap |
| native_linux_clocks_max_nsecs_v1 | u64, u64, u64, u64, mutbuf | 6 | raw u64 / write, trap |

The first two returns are numerical data over the full unsigned carrier range. A high result is not classified as an errno. The third entry returns status zero on success and writes exactly sixteen bytes: little-endian max_nsecs at offsets 0 through 7 and little-endian max_cycles at offsets 8 through 15. Its shape, shift, and denominator refusal returns the original EINVAL bit pattern and preserves the entire supplied output root. The ABI remains one ordinary Disjoint object with three export records, no imports, no relocations, and 992 metadata bytes.

The native component uses the unchanged independent `linux_clocksource_limits_native_cases` adapter for both corpus and reference interfaces. That adapter exposes the three export names, retains every original row and raw word, clones output buffers, and delegates expectations to the separately authored wide-integer reference. The source author and HIA interpreter are not used as native expected-result generators.

## Complete source data

The component-specific insertion in `source_paths` runs before the original recursive Python AST discovery. It includes all sixteen exact author-data pins from the independent adapter: eleven pinned Linux texts, the original Disjoint compiler lock, the full unit HIA parent, the literal goldens fixture, the complete candidate-author parent, and the complete mult_shift interpreter parent. The unchanged adapter checks complete bytes, SHA256, Git identity, mode, canonical paths, regular-file type, and stable file metadata around each read.

Other components do not execute this insertion or read limits data. Source declaration counts will be measured on an actual frozen build root; the integration source inventory and prior component build counts are not substituted for that measurement.

## Alignment and observation accounting

The limits component explicitly uses offsets 0 through 7. The original 4,910 rows contain 33 max-adjustment scalar cases, 209 max-raw-delta scalar cases, and 4,668 max-nsecs cases with an output view. Eight passes therefore plan 39,280 calls:

- 37,344 calls exercise the output view at eight offsets.
- 1,936 calls repeat scalar-only cases. These are repeated value observations and carry no physical alignment credit.
- A complete successful campaign would contain 78,560 ordered begin/return events. Actual counts and complete root-span bytes must come from its original journals.

The generic guard bytes, argument encoding, raw u64 comparison, exact root geometry, whole-root equality, sealed library loading, complete loaded text, export-address binding, and zero-new-execution saved replay remain unchanged. Scalar cases have no roots. Mutable-view cases preserve both complete guard regions and every payload byte. No packed field is converted through JavaScript or a lossy numeric representation.

The proposed source regression adds twelve current-candidate checks to the prior 118-control matrix. It includes a complete synthetic recorder pass through the unchanged production observation validator. Synthetic observations are pure model/data checks, not native calls. The two previously current Make/launcher assertions use explicit whole-file parent restoration; every other prior shared test method remains byte-identical. The new checks inspect the actual current registry, data insertion, ABI, observer, source launcher, Make fragment, and workflow.

## Bounded original source command

The common source launcher gains an eighth branch:

```sh
python3 -I -S -B tools/run_linux_ktime_leaf_checks.py \
  --component clocksource_limits --output /absolute/fresh/outside-checkout
```

It copies the original 28 named source files with their modes into a fresh private stage before project imports. It runs the ten original author controls and sixteen original typed-source/model controls, preserves their complete stdout and stderr, and records all 4,910 full-width corpus rows together with goldens, mutations, divider observations, properties, parser refusals, wrong-model witnesses, and author-source refusals. The collector reads original lists; it does not rerun the interpreter or oracle. Unknown staged reads and execution events remain rejected. This integration checks the branch configuration and collector with pure data without repeating those original 26 tests.

`tools/linux_time64_native.mk` adds only the corresponding source target. Its existing ordinary build/run/verify macros and the Actions job lifecycle are unchanged. The automatic workflow adds this component and the three missing source-data trigger patterns. It does not dispatch or rerun a workflow.

## Qualification boundaries

The independent adapter's actual fourteen-control result is bound by report `c50808a1593b0404fe136fdd30e1251a0584a2e8` and original command records `6a7d4362e8e787507feded809bf15a680632b935`. The shared integration's own source, build, host, and saved results must be recorded separately when they occur.

The fixed Core/Disjoint toolchain, original gate, static whole-text identity, complete export stack policy, strict bool profiles for unrelated existing leaves, and existing library-observation boundaries are not modified. This supplied-value component adds no clock hardware, syscall, scheduler, ownership, guest, or default-runtime path. Existing full-Linux status flags are unchanged.
