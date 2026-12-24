# Shared signed 64-bit and 32-bit Linux conversion campaigns

This is a frozen source candidate for adding `kstrtoll` and `kstrto32` to the ordinary time64 native runner. It extends the existing 23-component source tree at `fcb6944cc3db143cd5380722760fc877704ba921` to 25 registered components. The candidate has not executed a preparation job, source suite, compiler, native subject, or CI job. The root agent owns every future process start and main-branch update.

## Public contracts

| Component | Public entries | Arguments | Output | Original cases | Planned eight-offset rows |
| --- | --- | --- | --- | ---: | ---: |
| kstrtoll | native_linux_kstrtoll_v1 | readbuf, raw u64 base, mutbuf | 8 complete bytes | 12,764 | 102,112 |
| kstrto32 | native_linux_kstrtouint_v1; native_linux_kstrtoint_v1 | readbuf, raw u64 base, mutbuf | 4 complete bytes | 18,670 | 149,360 |

Every entry retains parameter codes `[6,1,7]`, five flattened words, result code 1, effect mask 14, and metadata contract 1. A return value is a complete u64 word: zero is success, and the raw encodings of -22 and -34 are refusal data. Invalid shapes preserve both complete roots. The input capture, first NUL, raw base word, and complete initial output come from the already published independent cases. Only the fixed source contract uses the base word's low 32 bits; the adapter and recorder retain all 64 bits.

The two original corpora and independent integer models are unchanged. Each future ordinary call owns separate input and output allocations. Offsets 0 through 7 remain an explicit plan for this shared candidate. The prior private ordinary campaigns already recorded 102,112 and 149,360 returns, but their runner identities are respectively `99d3f0333cabbe557e6981f61138e855cf86e0df` and `4338f4711cdd644ddae0628c386d62eb378af813`. Their actual reports are retained as immutable fixtures. Those results do not qualify the new shared runner.

## Production changes

The native file adds two registry entries, two corpus routes, two component-specific author-data branches, and the two offset policies. The shared observation validator now requires exact JSON containers and field types. Observations have exactly six keys. Encoded arguments have exactly one word or hex key. Roots are an exact list of dictionaries with exactly index, allocation_address, address, before_hex, and after_hex. Indices, alignment, addresses, results, and scalar words require exact Python integers; booleans and floats cannot obtain credit through numeric equality. Hexadecimal data requires exact strings equal to the complete canonical original bytes.

The other 35 native functions and GuardedRoot remain byte-identical to the shared23 parent. Compiler invocation, static composition, gate, decoder, fixed 65,536-byte stack bound, loaded text comparison, sealing, native call, journal, and saved replay bodies are unchanged. The static helper remains `8ee2dcae191015a71a8301a4559e853da09a16a6`. There is no new guest, default runtime, ownership, privileged, or hardware integration.

## Bounded source entry

The launcher adds the original signed 19-method class and original 32-bit 22-method class. It initializes the actual defining globals used by their functions instead of calling their command-line mains. It retains all five original observation lists and copies the real VM COUNTERS without replay or normalization. Calls may exceed returns when a bounded interpreter refuses an input; those differences remain visible.

The new declared launcher inventories contain 29 and 31 paths. These are planned inventories excluding the documentary file that each original standalone main snapshots. The original actual SOURCE19 and SOURCE22 reports describe 30 and 32 inputs respectively; they are not relabeled as measurements of this new launcher. Actual preparation and execution must measure the new read sets and preserve every input byte and mode.

The signed current author and lock contain a published top-level commit alias in addition to the original nested linux.commit. The candidate pins the current f347194a / 2bb6b227 files, checks equality of both commit fields and the complete author lock literal, and retains the exact two insertion inverses to the original a9734919 / c7a35737 SOURCE19 tuple. Original 19 and 22 methods and HIA remain unchanged.

## Controls and lineage

The planned shared suite has 256 tests: all original 232 plus 24 new current controls. Two hundred prior explicit test bodies are byte-identical; four unsigned ancestry methods use explicit complete shared23 restoration. Both existing 14-test adapter suites remain intact. Every historical assertion is retained and the complete current control file reverses to the full shared232 parent fixture.

The new methods directly inspect the actual 25-component files. They check ABI records, all 21 and 23 author pins, full corpus fields, owned outputs, two complete synthetic root journals, literal endpoints, syntax/overflow/range priority, exact JSON types, guard bytes, address separation, copied runpy globals, the original five evidence lists, current source inventories, source entry pin refusals, and the report writer. Genuine JSON counterexamples include booleans and floats equal to integers, root indices, empty dictionary/string root containers, extra or missing keys, and noncanonical hex. The synthetic journals are explicitly source/model evidence and produce no native calls.

Each old push and pull-request path list is preserved independently. Eighteen new path filters and two matrix entries are added. The existing generic ordinary build/run/verify commands and readonly-alias job are unchanged. Original SOURCE19/SOURCE22 and adapter19/adapter22 suites are not imported or rerun by the shared controls; the future bounded source entries have separate execution and evidence.

All before/after source identities, full sequential substitutions, complete inverses, immutable parent fixtures, and exact future requests must accompany qualification. Any failed preparation or source run is retained; it is not overwritten or credited as a pass.
