# Native dynamic Linux bitmap binary operations v2

This additive component implements the dynamic-count LE64 paths of Linux `bitmap_and`, `bitmap_or`, `bitmap_xor`, and `bitmap_andnot`. It accepts the full unsigned-32 count domain without a component capture/count cap. The qualification driver retains original-tool builds, actual HIA and locked original-C observations, protected and persistent owners, deliberate wrong modules, and separately audited saved replay. Only successful terminal reports establish native qualification. Default runtime adoption, concurrent/atomic use, and full Linux acceptance remain **HOLD**.

## Extents and word semantics

The public count is a full unsigned 64-bit carrier; the implementation takes its low unsigned 32 bits. The original binary paths use a word-count calculation promoted by `sizeof(long)` to 64-bit `size_t`:

```text
n = raw_nbits & 0xffffffff
required_bytes = ((n + 63) // 64) * 8
```

This addition has no unsigned-32 wrap. The maximum required extent is 536,870,912 bytes. Only normalized count zero needs zero bytes. The final 63 unsigned-32 counts still require their complete large extent and refuse a short capture. The `size-wrap32` wrong module explicitly distinguishes an accidentally narrowed alignment expression.

For nonzero counts the implementation checks the full destination and left extents, then `right_offset <= pair_length`, then the complete right extent using subtraction only after that bound check. It performs no store until all checks succeed. A metadata refusal preserves every captured owner byte and returns unsigned `-EINVAL`.

For normalized zero, HIA returns zero before inspecting extents or the right offset, borrowing slices, or deriving a pointer. The complete raw offset is intentionally ignored on that HIA path. A nonzero count retains its entire unsigned 64-bit right offset; it is never truncated to 32 bits.

AND and ANDNOT mask every bit at or above the logical count in the complete last word and return one exactly when the selected result is nonzero. OR and XOR retain the entire final word, including padding bits, and return HIA status zero for original C void. Every operation preserves destination bytes after the required extent and the entire readonly pair owner. The mutable destination must be independent of both readonly slices; the slices themselves may overlap exactly or partially.

## Public ABI and original C result types

All four exports use logical kinds `[6, 1, 1, 7]` with effects 14. These encode a readonly view, two scalars, and a mutable view, totaling exactly six physical words:

| Physical word | Value |
|---:|---|
| 0 | Readonly pair pointer |
| 1 | Captured pair extent |
| 2 | Entire raw `nbits` carrier |
| 3 | Entire raw right-offset carrier |
| 4 | Exclusive destination pointer |
| 5 | Captured destination extent |

The exports are `native_linux_bitmap_and64_v2`, `native_linux_bitmap_or64_v2`, `native_linux_bitmap_xor64_v2`, and `native_linux_bitmap_andnot64_v2`. The original public ABI limit is checked before compiler dispatch. The original compiler, native gate, ELF validator, and 65,536-byte stack policy remain unchanged.

Original-C wrappers receive `(unsigned long *dst, const unsigned long *left, const unsigned long *right, unsigned int nbits)`. AND and ANDNOT return actual C `_Bool`, exposed by the reference helper as `bool8`; ctypes uses `c_bool` and records real Python `True` or `False`. OR and XOR return actual void and record `None`. HIA continues to return unsigned integer words. Verification checks exact result types, and only then compares HIA's integer result with the observed original boolean where applicable.

The FFI journal also enforces these distinctions. A saved integer `1` is not accepted as a C boolean `True`, and `0` is not accepted as `False` or void `None`. Changed-observation detection compares canonical JSON representations so Python's loose `True == 1` equality cannot hide a type corruption.

## Captured owners and C eligibility

Each allocated case has exactly two physical owners: destination 0 and readonly pair 1. Left starts at the pair view's beginning; right starts at its full-width byte offset within that same owner. Actual C pointers must preserve `right_pointer - left_pointer == right_offset`. Copies into separate left/right owners cannot satisfy this contract. The complete HIA and C owners, including guard spans, must all be disjoint except for the intentionally shared readonly views inside one pair owner.

HIA permits byte alignment. C projects each entire owner to align the effective destination and left pointers to eight bytes. Right is C-callable only when its offset is a multiple of eight and is inside the captured pair; a single whole-owner projection preserves the physical readonly alias geometry. Every extra alignment byte, logical prefix/tail, and canary is recorded before and after the call.

C eligibility therefore requires HIA admission, `right_offset <= captured_pair_length`, and `right_offset % 8 == 0`, including zero-count cases. HIA zero still ignores an arbitrary offset. When that offset cannot produce a legal C pointer, the C side is skipped before deriving it; skipped records have `argv=None`, `value=None`, and no FFI events. The model's C eligibility and expected return fields follow this transport boundary without narrowing HIA's zero-count contract.

The protected worker maps the pair readonly and destination writable. It records exact required end positions separately for destination, left, and right. A right slice at the end of the pair can meet a guard while the left slice ends inside the owner. Guard counts are derived from physical geometry rather than inferred from a captured length or from a different slice's end.

## Locked original reference

The dedicated lock pins Linux commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`, 24 complete original files, 17 unchanged selected regions totaling 3,006 bytes, and eight unchanged function definitions totaling 2,394 bytes. Its 75-input reference closure retains original generic binary implementations, dynamic inline wrappers, size/word macros, and checked Linux type bridges. Original function bodies are not replaced by a model.

The reference helper exports `oracle_bitmap_and`, `oracle_bitmap_or`, `oracle_bitmap_xor`, and `oracle_bitmap_andnot` with the four-argument C signature above. Its `c_signatures()` explicitly distinguishes `bool8` and void. The host bridge requires little-endian LP64, unsigned 32-bit count, and one-byte C bool. Dynamic runtime inputs select the generic paths; compile-time constant specialization is outside the profile.

The native campaign must build its own fresh C pair, retain both complete libraries, and require identical bytes, exact expected dependency output, only the four exports, no unresolved imports, and no `DT_NEEDED`. Commands, stdout/stderr, controlled environments, GCC/assembler/linker identities, original regions, source snapshots, and ELF checks are all retained. The preliminary reference build is separately labeled and is not substituted for the campaign pair.

The reference preparation retains two source-creation guard failures and their exact scripts/history. Those guards did not create a candidate or invoke a C compiler. The first actual preliminary C pair succeeds. This history is kept separate from any later original-tool build or native qualification result.

## Planned native catalog

The driver derives the plan from the frozen catalog; actual counts require terminal reports:

| Group | Planned HIA calls |
|---|---:|
| Ordinary isolated cases | 6,292 |
| Allocated protected cases | 464 |
| Raw metadata/no-access cases | 6,268 |
| Retained-lifetime calls | 14 |
| Actual wrong-module witnesses | 8 |
| Total | 13,046 |

The legal original-C plan is 5,408 ordinary-process calls and 108 protected calls, totaling 5,516. Every raw-null case skips C. Allocated HIA refusals and nonprojectable C offsets also skip C while retaining complete C before/after owners. Raw HIA calls are restricted to metadata refusal or normalized zero with no access; no synthetic large extent is misreported as an equally large resident array.

The catalog covers counts 0–258, complete-word shortages, all byte phases for selected counts, offset boundaries and full-width offset carriers, exact and partial readonly overlap, old policy limits, high count carriers, final-word padding, boolean zero/nonzero outcomes, and the maximum unsigned-32 interval. Eight positive cases actually use 1 MiB destination ranges and real captured left/right ranges, two per operation, with observed tails. The protected plan includes all final 63 unsigned-32 counts with empty owners, which must refuse.

Four full 65,536 byte-pair domains are exercised by the independent model tests, not automatically counted as native observations. The actual native catalog is the finite plan above. The independent tests also check every catalog model result, pointer eligibility, literal wrong outcomes, retained state, and two real Python hash-seed subprocesses.

The 14-call retained sequence preserves destination/pair addresses and allocation generations while mixing operations, refusals, zero counts with an ignored out-of-range offset, high carriers, exact/partial aliases, and five caller byte assignments. Verification reconstructs both sides' separate states across 13 previous-after → caller-update → next-before transitions, including allocated skipped-C snapshots. Full readonly bytes and destination tails remain observed after every call.

## Build, wrong subjects, and observation controls

The driver compiles the correct source and eight actual modified sources. Each module receives two original subject compilations, an original compiled prelink gate, ordinary ELF validation, and complete stack proofs for every export. A successful batch has nine modules, 27 compiler processes, nine native gate calls, and 36 export stack proofs. Attempted compiler invocations are independently journaled at `subprocess.Popen` with exact variant/path/argv, separately from completed-module counts.

The eight changed variants are `legacy-capture-cap`, `legacy-count-cap`, `size-wrap32`, `and-keeps-padding`, `or-uses-and`, `xor-uses-or`, `andnot-uses-and`, and `drops-boolean-result`. Every one executes a safe distinguishing witness after its original gate and stack proof. The original C side always uses the correct unmodified source and unmodified model expectation where a C call is legally admitted. A wrong HIA variant never changes the original-C expectation.

The saved verifier additionally rejects 44 ordinary and eight raw observation corruptions. Controls cover scalar status, boolean value and exact boolean type, void return, whole destination and pair bytes, left/right/unused pool regions, padding and tails, original pointers/counts/offsets, shared and partial alias geometry, skipped-call markers, complete physical overlap, loaded text, retained updates/addresses, and typed FFI attempt/return events. These are saved-data controls and add no target execution.

Each real FFI call is journaled before entry and after return with exact export, physical arguments, and result type. Every complete owner and loaded file/text identity is checked around every call. The loaded HIA module and C library are sealed against mutation. Per-operation counts, true/false bool returns, void returns, alias modes, zero operations, skip reasons, and 1 MiB observations are derived from those retained records.

## Audited replay and retention

The replay guard permits only the fixed trusted decoder command on each complete immutable HIA text section. Nine modules verified at top level and in both parts produce exactly 27 decoder subprocesses. The guard must complete with zero rejections and become inactive. No new compiler, target library load, HIA/C invocation, alternate execution route, or guest is admitted during replay; first-line guards protect both load and invocation boundaries.

Replay binds the complete source/tool/runtime closure, original-C provenance, every native observation/event, exact campaign-local part paths, and retained continuity. Both parts must reference the same build and C reference. The protected child retains its command, full streams, exit, timeout, and stopped process group. A valid report from another campaign is not interchangeable with a retained part.

The dedicated workflow includes exactly the sorted native `source_paths()` closure plus the pinned original compiler-capsule glob in both push and pull-request filters. It does not use broad source/test/tool globs. Root Makefiles, unrelated coverage edits, and other components are outside the closure. The author/HIA/ABI/catalog/tests/reference originals, non-Python tool/stack inputs, qualified loader/audit, this document, workflow, and actual restoration helper are bound.

A complete evidence bundle must preserve all builds, C pairs, raw/native/protected records, failures and preparation history, source snapshots, original tools/capsule, compiler-attempt journal, audited replay, and independent file-only state/readback checks. Every member requires a size/hash/mode manifest and complete archive/live comparison. The independent final reader and receipt remain outside the archive so they can bind its completed bytes.

Use fresh directories for each stage:

```bash
/usr/bin/python3 -I -S -B tests/test_linux_bitmap_binary_dynamic_v2_native.py \
  --build --core-compiler /path/to/qualified-tools/core/native-compiler-rebuilt-2 \
  --disjoint-compiler-dir /path/to/qualified-tools/disjoint --output /fresh/build
/usr/bin/python3 -I -S -B tests/test_linux_bitmap_binary_dynamic_v2_native.py \
  --run /fresh/build/report.json --output /fresh/native
/usr/bin/python3 -I -S -B tests/test_linux_bitmap_binary_dynamic_v2_native.py \
  --replay /fresh/native/report.json --output /fresh/replay
```

The result concerns exclusive-access dynamic functions and observed physical cases. It does not assert identical instruction-level access order, compile-time specializations, concurrent/atomic equivalence, overlapping destination/source use, all possible resident extents, guest/default adoption, or full Linux acceptance. Absolute host/tool bindings remain explicit; fresh-location self-contained restoration is a separate claim requiring its own successful execution.
