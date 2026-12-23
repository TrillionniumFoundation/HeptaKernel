# LP64 jiffies-to-units ordinary native adapter

This independent adapter maps the frozen supplied-HZ source corpus to the existing ordinary native runner. Its sixteen source controls passed once under job `1a2a492e639-d253-15973` after the separately reviewed preparation passed under `1a2a4921fb2-d253-1595f`. The run performed no compilation, source interpretation, decoder or gate execution, library load or native call.

The preceding source26 job `1a2a47a6343-d253-15679` passed 26 controls. The separate completed-data peer `7e9bab2e7dad57c87e6013387893f2d828ea3ce1` read all seven original streams without rerunning the interpreter. That source qualification does not qualify this adapter or a future machine object.

## Interface and Linux widths

| Export | Output value carried in eight little-endian bytes |
|---|---|
| `native_linux_jiffies_to_msecs_hz_v1` | Linux u32 milliseconds, zero-extended |
| `native_linux_jiffies_to_usecs_hz_v1` | Linux u32 microseconds, zero-extended |
| `native_linux_jiffies_to_nsecs_hz_v1` | The already narrowed u32 microsecond result widened and multiplied by 1000 |

Each entry takes raw ticks, raw HZ and a mutable output view: codes `[1,1,7]`, four flattened u64 words, raw u64 status, effects 12 and metadata contract 1. The component key is `jiffies_to_units_hz`; `output_index` is 2. The source expectation is three exports, no imports and 992 metadata bytes (32 + 3 × 320). Fresh object, ELF, complete text, export-address and unchanged stack checks remain necessary before machine execution.

For Linux commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`, normalize HZ to low32 and admit 12 through 12287. Reduce unit/HZ by its GCD. Multiplication wraps at u64 before division. Milliseconds also add denominator minus one with u64 wrap before division, then narrow to u32. Microseconds narrow their floor quotient to u32. Nanoseconds multiply that narrowed microsecond value by 1000.

One tick at HZ 13 produces 77 milliseconds, 76923 microseconds and 76923000 nanoseconds. At HZ 2000, maximum u64 ticks produce zero milliseconds after the rounding addition wraps, 4294966796 microseconds and 4294966796000 nanoseconds. The separate jiffies64 oracle is not substituted.

## Complete corpus and output ownership

`selected_cases()` preserves all 41,121 original rows, order, names, exports, raw scalar words and output lengths. It adds only the runner mapping, a provenance label and independently owned output bytes. `expected(case)` calls the unchanged wide-integer reference and returns a complete cloned argument tuple. It preserves refused outputs byte for byte. Full raw HZ bits remain in recorded arguments; normalization belongs to the original model and implementation.

Sixteen completed source controls cover the three ABI records, every original case, all 72 literal goldens at eight offsets, shapes and invalid HZ, high-bit aliases, u32 narrowing and nanosecond ordering, clone independence, malformed carriers, whole pin identities, path refusals, the fixed runner interface and twelve synthetic observation mutations. Synthetic records explicitly carry zero machine calls.

A future component-specific alignment tuple is `(0,1,2,3,4,5,6,7)`: 41,121 × 8 = 328,968 calls is a plan only. Adapter controls use one synthetic offset per corpus row and all eight for the literal goldens, without claiming native alignment qualification.

## Exact source data and ancestry

The adapter's ordered 23 author pins contain 20 complete Linux files, the unchanged compiler lock and two complete parent-source fixtures. `author_data_paths` checks bytes, SHA-256, Git identity, mode and canonical paths. Other component keys return an empty set before root conversion or file I/O. Future shared integration must use this branch only for this component and deduplicate it with the ordinary Linux-lock reader.

Nine explicit substitutions derive the adapter from `75763598e0eb92ed1a69fed19ef0d7e222d4fbc8`. Complete `clone_args`, `expected` and `_checked_pin` functions remain byte-identical. A separate complete forward/reverse record derives the sixteen controls from `ef828f7cbdf8922cf96a5063434c6f7ce8abbc3c`. The generic runner is inspected only as immutable `37f22aa8a2dc3b56d7ab7691b0bf8def1c8d40c9`; it is not imported or modified.

The completed isolated preparation copied the frozen source26 root's 33 original files and added the adapter, controls, the original draft of this document and three lineage fixtures. All 39 files matched the declared identities and retained their complete bytes and modes before and after both stages. The source run recorded 37 functional paths and four loaded project modules; the separate 39-path read census includes the initial and final full snapshots. The earlier nonfunctional draft document stays an unchanged historical input even though main now has a qualified-source document. Tempfile refusal controls require the established dir_fd audit attribution; the simplified source26 auditor is unsuitable for that cleanup path.

This increment adds only independent adapter/control/document/fixture paths. Shared registry, static helper, Make, workflows and the frozen source26 root remain untouched. The completed source run saved 41,121 complete corpus observations, 576 literal observations and twelve refusal observations; authoritative exit status and complete inner and outer logs are retained. The report is Git blob `dfd260fbc04e33eda44c20575d43da2c952f7ecb`, and its original process records are `d001df7f61773dfa964a7a336062f4ea8a78f2fa`. The original source26 suite was not rerun; machine build, calls and saved replay remain separate later stages. This publication-only status update is outside the immutable executed tree, whose original draft bytes are preserved in the evidence.
