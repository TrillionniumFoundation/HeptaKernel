# Clocksource limits native-case adapter proposal

This increment adds an independent data adapter and fourteen pure Python controls for the three supplied-value clocksource-limit exports. It does not change the published HIA, author, ABI, independent reference, 4,910-row corpus, typed interpreter or original source qualification. The shared native runner, static admission helper, Make fragments and workflows remain outside this increment.

The original source and its complete source-only capsule are published at `4ef759d77e60c8cca551a38a84182d50e715d5a6`. The immutable source receipt records 26 original source/interpreter controls. Those controls are not rerun or counted as new adapter controls. At the preparation stage described here, the new fourteen controls have not been executed and no machine qualification is claimed.

## Public records and result interpretation

| Export | HIA parameters | Flattened words | Result | Effects |
| --- | --- | ---: | --- | ---: |
| `native_linux_clocksource_max_adjustment_v1` | `u64` | 1 | scalar `u64` value | 8 |
| `native_linux_clocksource_max_raw_delta_v1` | `u64` | 1 | scalar `u64` value | 8 |
| `native_linux_clocks_max_nsecs_v1` | `u64,u64,u64,u64,mutbuf` | 6 | status `u64` | 12 |

All three records use metadata contract 1 and result code 1. There are no imports or external call relocations. A future single object is expected to have three public ABI records and 992 metadata bytes: `32 + 320 * 3`. This is a source expectation, not a compiled-object receipt.

The first two exports return full unsigned values. In particular, the maximum raw-delta result for `2^64-1` is `16140901064495857661`; its high bit does not make it an errno. The mutable-view entry returns status zero or the raw u64 encoding of `-EINVAL`. Its successful sixteen-byte output contains two little-endian u64 fields: maximum nanoseconds at offset 0 and maximum cycles at offset 8. Every refused call preserves the entire supplied output, including wrong-length roots.

The existing ABI already has the shared reader's required `linux_reference:{commit,lock}` object. It needs no compatibility rewrite. The static helper's existing ordinary-u64 branch already describes these scalar and mixed-view signatures; neither bool admission nor a new static profile is proposed.

## Adapter interface

The new file is `tests/linux_clocksource_limits_native_cases.py`. Its `COMPONENT` is `clocksource_limits` and its `EXPORTS` tuple explicitly lists the three original reference constants in ABI order. The original reference intentionally has no `EXPORTS` tuple, so a future `CORPUS_MODULES` entry must use this adapter as both the case and reference module.

`selected_cases()` delegates enumeration to the unchanged original corpus, copies every row dictionary and scalar argument list, and independently owns every mutable output as a bytearray. It retains the original `id`, `entry`, `args`, `origin` and `output_index` fields, their order, all duplicate stimuli and all full-width scalar words. It neither normalizes high bits nor replaces repeated cases. The output index is `None` for the two scalar entries and 4 for maximum-nanoseconds cases.

`expected(case)` directly calls the unchanged independent wide-integer reference. It does not interpret scalar values as status codes, implement an alternate arithmetic algorithm, or use HIA execution to obtain expected results. `clone_args()` rejects unsupported Python carrier types separately from Linux errno cases; it preserves wrong output lengths for the actual shape-refusal corpus.

The adapter is a seven-edit whole-file derivative of the reviewed mult-shift data adapter `e93e3fcb2ca76543e2b88dd9e76d29cf96123da8`. The complete forward and inverse are retained in the review data. The functions `selected_cases`, `expected` and `_checked_pin` retain their complete parent text. This ancestry establishes provenance only; it does not inherit the parent's source or machine test results.

## Full source-data closure

`author_data_paths(root, component=...)` validates exactly the sixteen original author pins before returning them. Each check binds canonical relative location, regular-file type, stable file metadata, byte length, SHA-256, Git blob identity and POSIX mode. Another component returns an empty set before converting the root or performing file IO.

Eleven pins are complete Linux files from commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d` under `tests/linux_reference/clocksource_limits_locked/`. The five other data inputs are:

- `compatibility/hia-link-disjoint-toolchain-lock.json`
- `tests/fixtures/linux_clocksource_limits_v1/linux_ktime_units_v1.hepta.txt`
- `tests/fixtures/linux_clocksource_limits_v1/literal_goldens.py.txt`
- `tests/fixtures/linux_clocksource_limits_v1/candidate_author.py.txt`
- `tests/fixtures/linux_clocksource_limits_v1/linux_clock_mult_shift_v1_text.py.txt`

The eleven Linux paths overlap the shared `locked_linux_paths()` result. A future native source set must deduplicate these paths while retaining the adapter's complete identity checks. Python-like fixture text remains source data and is never imported or executed by the adapter.

The isolated control root contains the original 28 files plus the three new adapter/control/document files, for 31 physical source files. The planned functional read set is 24 files: the adapter and its controls, the original reference and corpus, original HIA/ABI/lock/author, and all sixteen pinned data files. The original author is parsed as data. Only four project modules are allowed to execute: the new controls, new adapter, original cases and original reference. No original HIA interpreter, author module or old source-test module is imported. All 31 files receive complete byte/mode checks and snapshots before and after the approved new controls.

These 31 and 24 counts describe this pure adapter campaign. The complete native build closure must be discovered and frozen independently after any shared integration; it is not inferred from either count.

## Fourteen planned pure controls

The new controls cover the exact three ABI records and one-object metadata arithmetic; all 4,910 cloned rows and their ownership; complete original-oracle results and full-buffer preservation; strict raw-word and byte-carrier handling; high-bit scalar return values; complete sixteen-byte output literals; the three u32 aliases versus the full u64 mask; every mutable-view refusal; the eight-alignment plan; exact sixteen source-data pins; another component's zero-IO branch; hash/length/Git/mode/path/type refusal fixtures; Python-carrier rejection; and the adapter's exact imports and direct oracle route.

The driver retains every original model row as JSONL with exact Python integers and complete before/after buffers. It also retains refusal fixtures, counter summaries, complete inner stdout/stderr, the exact request and outer process streams, input snapshots, and before/after byte/mode inventories. Pin refusal fixtures are created only inside the fresh control output and retained there; the temporary symlink witness is removed by an explicit absolute path.

An execution barrier rejects process creation, native loading, network access, and undeclared project execution or source IO. It permits only the four declared project modules and writes under the fresh output. Merely reading or parsing a project source file provides no machine or original-suite credit. Any failure remains a failed original cohort.

## Prospective ordinary-host integration

After review, the owner of the shared runner can make four explicit changes while preserving the existing machine pipeline:

1. Add `clocksource_limits: linux_clocksource_limits_v1` to `COMPONENTS`.
2. Add `clocksource_limits` to `CORPUS_MODULES` with `linux_clocksource_limits_native_cases` on both sides.
3. Include this adapter's `author_data_paths` only for this component, retaining all old source discovery and provenance checks.
4. Return the full alignment tuple 0 through 7 for this component, keeping the existing component-wide observer and saved-data validator unchanged.

The published runner used for interface review is `328be69a6e34b6276e28ba2d1a66ec0c5802027d`; the static helper is `8ee2dcae191015a71a8301a4559e853da09a16a6`. The independently owned mult-shift candidate may be integrated first. The limits increment must compose with that candidate rather than overwrite it.

The existing component-wide loop repeats all entries for every chosen alignment. Its prospective exact call plan is therefore:

| Entry | Original rows | Repetitions | Planned calls | Physical alignment coverage |
| --- | ---: | ---: | ---: | --- |
| Maximum adjustment | 33 | 8 | 264 | None; scalar arguments only |
| Maximum raw delta | 209 | 8 | 1,672 | None; scalar arguments only |
| Maximum nanoseconds | 4,668 | 8 | 37,344 | Whole output root and guards at offsets 0 through 7 |
| Total | 4,910 | 8 | 39,280 | 37,344 mutable-view calls only |

The 1,936 scalar calls are repeated input observations and must not be described as buffer-alignment tests. Wrong-length mutable roots remain in the plan and receive full-root comparisons. This proposal does not alter the generic observer to reduce scalar repetitions.

A future build must retain original qualified compiler validation, original admission gate, object/ABI/full-text binding, loader checks, exact linker/tool provenance, and all-export stack analysis under the unchanged policy. The build, native calls and saved replay each require separate actual reports. The new adapter controls cannot grant any of those results, syscall completeness, default-runtime integration or physical-memory ownership.
