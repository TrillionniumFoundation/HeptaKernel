# Supplied-HZ jiffies64 units native corpus adapter

## Scope and current status

This candidate adapts the frozen jiffies64-to-units source corpus to the existing ordinary native runner interface. It preserves the HIA, ABI, Linux source lock, independent integer oracle, corpus, typed interpreter, 24 source controls and 36 literal goldens byte for byte. The adapter now passes all 16 pure data/ABI controls, with 35 unchanged source files, 33 exact functional reads and four loaded project modules. The separate registry proposal remains uninstalled. The 216,976 figure below is a planned native campaign.

The source24 campaign is independent. Its actual result belongs to its original request and report; this adapter does not rerun or inherit that campaign's execution.

## Interface

- Component name: `jiffies64_to_units_hz`.
- Adapter path: `tests/linux_jiffies64_to_units_hz_native_cases.py`.
- `EXPORTS` is the immutable oracle's two-export tuple.
- `selected_cases()` returns all 27,122 source cases in their original order, retaining the original `name`, `function`, `raw_ticks`, `raw_hz` and `output_length` fields.
- Each case also supplies `id`, `entry`, `output_index=2`, an explicit source origin and `args=(raw_ticks, raw_hz, independent_bytearray)`.
- `clone_args()` accepts exactly two full raw u64 integers and one contiguous byte carrier. It rejects booleans, negative or oversized words, non-byte formats and strided views. Every accepted output gets independent complete storage.
- `expected(case)` calls the unchanged integer oracle for the selected export and complete raw words. Success replaces the whole cloned eight-byte output. A shape or HZ refusal preserves every byte of the cloned original output. It never mutates the supplied case.

The independent formula remains `((ticks * (unit // gcd(unit,HZ))) mod 2^64) // (HZ // gcd(unit,HZ))`. HZ normalization belongs to that original oracle; the adapter retains high input bits for the actual ABI call. The output is one little-endian u64, with full raw u64 status. It is not a signed duration or a 32-bit result.

## Physical observation and planned calls

The original ABI has two scalar inputs and one mutable view: parameter codes `[1,1,7]`, four flat words, result code 1 and effects 12. The two scalar arguments allocate no memory roots. The output has one physical root, with the original generic runner's full prefix, payload and suffix guards.

The proposed runner branch selects output offsets 0 through 7. The buffer argument is logical index 2; the eventual recorder must preserve its actual address and modulo-8 relation rather than assigning the scalar arguments an alignment. The guard-prefix length is `32 + offset`, the suffix length is 32 and the payload length is the original case's complete declared length, including zero and invalid lengths.

All 27,122 cases at eight offsets would give 216,976 calls. The frozen corpus plans 27,022 successes and 100 refusals per offset, or 216,176 successes and 800 refusals across the eight offsets. These are expected matrix sizes, not measured native returns, loads or alignment results.

## Complete source-data dependencies

`author_data_paths(root, component=...)` checks all 19 original author pins by canonical path, complete size, SHA256, Git blob, POSIX mode and stable before/after metadata. Sixteen pins are the complete Linux lock inputs, including the whole 3,093-byte `timeconst.bc`; they overlap the generic Linux reader and are deduplicated by the source set. The other three are the Disjoint toolchain lock and the full parent HIA and typed-text fixtures.

Every other component takes the empty branch before root conversion or file access. The unchanged `_checked_pin` and `clone_args` functions are retained from the published nsecs adapter. Seven explicit full-text edits reconstruct the entire new adapter and invert to the original 8,306 bytes.

The units ABI already contains `linux_reference` and the lock's complete `local_path` aliases. No author, ABI, lock or HIA edit is necessary for discovery. The original source24 inputs remain immutable.

## Separate shared registration proposal

The full uninstalled proposal is derived from `tests/linux_time64_native.py` at commit `0b8c436bd1ba16cdee4b0f5f298287e4c9a5c099`, actual blob `37f22aa8a2dc3b56d7ab7691b0bf8def1c8d40c9`. Its four edits add one component, one corpus mapping, the component-specific author-data branch and the component-specific eight-offset branch.

Only `source_paths` and `campaign_alignments` change among existing functions. The compiler selection, static admission, gate, ELF/text/ABI/stack checks, sealed loader, full-root observer, journal and saved replay are unchanged. The proposal is kept outside the active shared path. Later shared integration must use its then-current complete parent and independently measured closure; it must not transplant a historical source count.

## Pure controls

The new 16 controls check the frozen complete source/ABI, every original case and raw word, every oracle result, whole synthetic roots, all 36 literal goldens at eight offsets, shape and HZ refusal preservation, high-HZ aliases and wrap witnesses, clone independence, strict Python carrier errors, exact oracle forwarding, complete 19/16 data closure, no I/O for other components, changed/missing/mode/path data refusals, historical generic contracts, corrupt-record refusals and the whole adapter inverse.

Synthetic records explicitly say `synthetic-adapter-data` and `machine_calls=0`. They have relative view offsets and complete byte spans; they contain no invented native address, load receipt or dynamic-call claim. The baseline generic source is read and parsed as immutable data, never imported or executed by these controls. Neither the author nor the typed HIA interpreter is imported.

Two path-data controls use fresh temporary files and a same-directory symlink under the future audit output. Their auditor must preserve actual `dir_fd` path attribution during standard-library cleanup and must reject source writes and all compiler, decoder, gate, ctypes, subprocess, native and guest execution. No source24 or machine request is embedded in the test module.

## Evidence and publication

The adapter's actual immutable Git is `75763598e0eb92ed1a69fed19ef0d7e222d4fbc8`; its seven-edit inverse is `61d37668da3ecf5071189878445081ada8380526`. The original reference/cases/source24/literals remain `0270c3a6`, `a1b7c340`, `064fd75c` and `c800f209` respectively.

The fixed parent adapter and parent generic runner are delivered as `.py.txt` data fixtures. The source test reads those exact full bytes and verifies the inverse; these fixtures are not alternative active implementations.

No new native result is claimed. Subsequent controls, shared integration and machine phases each need their own exact request, full source/tool closure, actual authority, complete original streams and separate result.

## Actual data/ABI qualification

The [original report](../validation/native-linux-jiffies64-to-units-hz-v1-20261223/native-adapter-source-r1/report.json) records 16 passing methods,
zero failures and zero errors. The unique process `1a2a46439f4-d253-153ee`
exits 0 with complete outer stdout 354 / stderr 0 bytes; the full inner streams
retain 42 and 3,415 bytes. All 35 source identities and the two cleanup standard
library files are unchanged. The original 29 source24 files are preserved and
that source-interpreter campaign is not rerun.

The original observations retain 27,122 corpus records, 288 literal-offset
records and 12 corrupted-record refusal witnesses. Every row is synthetic
adapter data with zero machine-call credit. The actual audit records all 685
raw filesystem path attributions, including 2 events bound to supplied
directory descriptors, while preserving the original OS operation arguments.
No forbidden operation occurs. Shared runner/Make/CI registration and actual
object/host qualification remain the next steps.
