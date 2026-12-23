# LP64 jiffies-to-units shared ordinary integration

This source candidate appends `jiffies_to_units_hz` to the existing nineteen-component ordinary runner and CI matrix. It uses the three original LP64 conversions, their independent integer model and the separately qualified adapter. The candidate has not run shared controls, compiled an object, loaded a library or executed a native call. Its exact parent is the nineteen-component R4 candidate, which retains all 169 methods and restores the final report writer omitted in R3. R3's successful inner test stream did not qualify that failed outer campaign. Parent qualification and publication remain separately recorded prerequisites for this candidate's exact preparation.

## Component contract

| Export | Parameters | Result bytes on success |
|---|---|---|
| `native_linux_jiffies_to_msecs_hz_v1` | ticks:u64, HZ:u64, out:mutbuf | u32 milliseconds, zero-extended to eight bytes |
| `native_linux_jiffies_to_usecs_hz_v1` | ticks:u64, HZ:u64, out:mutbuf | u32 microseconds, zero-extended to eight bytes |
| `native_linux_jiffies_to_nsecs_hz_v1` | ticks:u64, HZ:u64, out:mutbuf | the narrowed microsecond value multiplied by 1,000 |

The records remain `[1,1,7]`, four flattened words, raw u64 status, effects 12 and contract 1. There are three exports, no imports and an expected 992 metadata bytes. The adapter has output index 2. A successful operation writes the complete eight-byte result. Invalid output shape or normalized HZ returns raw u64 EINVAL and preserves the entire output allocation. Raw input words are recorded without normalization; only the original model and HIA normalize HZ to its low 32 bits and admit 12 through 12,287.

The supplied Linux LP64 semantics remain distinct from jiffies64 conversion. Multiplication wraps at u64 before division. Milliseconds add the reduced denominator minus one with u64 wrap before division; both millisecond and microsecond results then narrow to u32. Nanoseconds use the already narrowed microseconds. For one tick and HZ 13 the results are 77, 76,923 and 76,923,000. For maximum u64 ticks and HZ 2,000 the millisecond rounding addition wraps to zero; the other two results are 4,294,966,796 and 4,294,966,796,000.

## Narrow shared changes and original source entry

The native runner changes only four explicit insertions: the component mapping, its two adapter module routes, the component-scoped author-data branch and the component-specific eight-offset policy. Complete build, static admission, ELF, text, stack, loader, guarded-root, argument, observation and saved-replay functions remain byte-identical. The current static helper `8ee2dcae191015a71a8301a4559e853da09a16a6` and its strict u64/bool admission contracts remain unchanged.

The adapter's ordered 23 author pins contain twenty complete Linux files, the original compiler lock and two original parent-source fixtures. Its strict reader binds path, bytes, SHA-256, Git identity and mode. The source closure adds those data paths only for this component, before the existing Python import walk. The nineteen existing components retain their mappings and alignment policies.

The shared leaf launcher gains one branch for the original 26-method LP64 source suite. Its 32 functional inputs are the original source33 set without the nonfunctional draft document. The complete seven original observation lists and actual interpreter counters are collected from the original suite namespace. They are not recomputed. In particular, deliberate fuel-refusal cases make calls and returns differ by fifteen; the collector must preserve that fact. All original eleven branches and 171 pins are preserved; fifteen nonoverlapping pins bring the total pin table to 186.

The Make fragment adds only the bounded source target and its phony declaration. The existing logging macro and build/run/verify recipes are retained. Both workflow events receive the same nine new source/fixture patterns, while retaining each event's complete parent list, including their existing differences. The matrix appends the twentieth component. No workflow dispatch is performed by this source increment.

## Independent current controls and original methods

The new direct controls are designed to verify the actual current component, complete three-record ABI, exact twenty-file Linux closure, adapter field and corpus order, raw-word and width witnesses, complete output and guard observations, malformed records, original launcher lists and counters, staged file refusals, Make recipe and event-specific trigger coverage. They extract only named pure value/data/filesystem functions from the generic source; they do not import its machine path.

All 169 preceding shared and adapter methods remain in the suite. Historical assertions continue to bind exact complete ancestors. Four direct parent methods require explicit whole-parent restoration for the extended control/launcher/Make/workflow texts, and the other 137 shared methods plus 28 earlier adapter methods retain their complete bodies. Complete forward/reverse records account for every metadata and restoration change. The new component gets direct current-source tests rather than changing a prior oracle or patching global module state.

The original source26 suite and independent LP64 adapter16 are not rerun by shared integration controls. Adapter16 already passed under `1a2a492e639-d253-15973`, with report `dfd260fbc04e33eda44c20575d43da2c952f7ecb`; source26 and its completed-data review remain independently recorded.

## Qualification boundary

The original corpus contains 41,121 rows: 13,699 milliseconds, 13,711 microseconds and 13,711 nanoseconds. The intended component offsets are 0 through 7. A complete future campaign would therefore contain 328,968 public calls and 657,936 ordered begin/return events, with 328,032 successes and 936 refusal returns. Complete root spans, including guards and the deliberately varied invalid lengths, would total 25,130,916 bytes. These are planned counts, not machine results.

The new source matrix may build the same observations from the unchanged independent model with synthetic addresses and complete byte strings. Such records provide source/model/observer evidence only. A real native campaign still requires the current immutable source closure, qualified tools, full object/library metadata and text, all export addresses, the original fixed 65,536-byte stack policy, a sealed subject load, complete native observations and separate no-execution saved replay. Existing or planned counts are not transferred between cohorts.
