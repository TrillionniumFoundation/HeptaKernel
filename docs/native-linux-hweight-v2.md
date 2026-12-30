# Software hweight v2: preserved HIA and original-C native qualification

This additive qualification compiles and executes the existing four software population-count exports against the exact pinned Linux C functions. It preserves the old 5,304-byte HIA source, original author, per-bit Python oracle, all 79,700 original case labels, repeated stimuli, and the 24 original scoped wrong-source variants. A twenty-fifth wrong source exercises a full unsigned 64-bit HIA return above `UINT32_MAX`.

Source/model checks alone do not establish native qualification. A completed result requires the original-tool build, the real native campaign, the audited saved replay, and complete retained evidence. The dedicated validation receipt records actual execution when available. Default runtime adoption and full Linux acceptance remain separate; full Linux acceptance is **HOLD**.

## Scalar interface and selected source profile

The HIA public interface is one unsigned 64-bit parameter and one unsigned 64-bit return for each export. The original public compiler limit is checked before compilation; each export consumes exactly one physical register word.

| HIA export | Counted input bits | Actual C export | Actual C argument | Actual C return |
| --- | ---: | --- | --- | --- |
| `native_linux_hweight8_v1` | Low 8 | `oracle_hweight8` | `unsigned int`, 32 bits | `unsigned int`, 32 bits |
| `native_linux_hweight16_v1` | Low 16 | `oracle_hweight16` | `unsigned int`, 32 bits | `unsigned int`, 32 bits |
| `native_linux_hweight32_v1` | Low 32 | `oracle_hweight32` | `unsigned int`, 32 bits | `unsigned int`, 32 bits |
| `native_linux_hweight64_v1` | All 64 | `oracle_hweight64` | Original GNU `__u64`, `unsigned long long`, 64 bits | LP64 `unsigned long`, 64 bits |

All HIA arguments remain the original full 64-bit words. At the first three C boundaries, the bridge converts only to `uint32_t`. In particular, the 8- and 16-bit functions receive all low 32 argument bits. Their unused upper argument bits must not be discarded by the driver, even though those bits do not contribute to the result. The 64-bit C entry receives the entire original value.

The driver uses `ctypes.c_uint32` for both parameters and results of the first three C entries. The 64-bit entry uses `ctypes.c_ulonglong` as its parameter and `ctypes.c_ulong` as its result. Every invocation checks the actual configured `argtypes` and `restype` before crossing the FFI boundary. Every stored observation and attempt/return event carries the actual entry, argument word, signature, and return type. Values must be Python integers, excluding booleans.

The native runtime requires Linux x86-64, little-endian bytes, 64-bit pointers, `size_t`, `unsigned long`, and `unsigned long long`, and 32-bit `unsigned int`. The retained C profile sets `CONFIG_64BIT`, uses `BITS_PER_LONG=64`, and explicitly disables `CONFIG_ARCH_HAS_FAST_MULTIPLIER`. This qualifies the original LP64 software path. It does not execute the alternative ILP32 or fast-multiplier source branches.

There are no memory arguments, output buffers, alias cases, protected memory cases, or retained mutable state in these exports. The driver does not fabricate such fixtures. Sealed library text and process isolation are still checked for every scalar call.

## Source preservation and original-C provenance

`src/linux_hweight_v1.hepta` remains 5,304 bytes, SHA-256 `4734b89649c5265a8d9a0bbd17e03941f9034d17348d77b4f7574dcbcd36bb14`. The new author delegates rendering and source validation to the preserved original author, checks explicit legacy-file pins, and refuses any change to the original HIA or old corpus/oracle inputs.

The Linux source is pinned to commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. The dedicated reference lock binds 14 complete original files and six exact selected regions totaling 1,702 bytes. These regions retain the original GNU `__u64` typedef, the original `BITS_PER_LONG` configuration, and all four unchanged `__sw_hweight8/16/32/64` functions. The four original function bodies total 1,552 bytes. Original repository attribution follows the inherited source locks.

The reference helper constructs only an explicit ABI context and four exported wrappers around those unchanged functions. Static assertions check the original parameter and return types, the GNU typedef route, LP64 widths, and source profile. The first three wrappers do not add an 8- or 16-bit truncation. The frozen helper binds exact wrapper bytes; the source lock binds original dependencies and source selection.

A fresh native campaign builds two C shared libraries using recorded compiler/subordinate-tool identities, full flags, a controlled environment, exact dependencies, and complete source snapshots. Both files and their `.text` must be identical. The ELF gate requires exactly four expected exports and no undefined symbols or `DT_NEEDED` libraries. A preliminary reference build, if retained, is labeled separately from the campaign's fresh pair.

## Complete existing case sequence

The new catalog maps every original row directly to its original label, entry, and full scalar input. It neither reorders nor deduplicates rows. The original 79,700 labels include 1,668 repeated `(entry, raw input)` stimuli, all of which remain distinct recorded calls.

| Entry | Original labeled rows | Appended wrong witnesses | Planned HIA and C calls per side |
| --- | ---: | ---: | ---: |
| 8-bit count | 3,733 | 6 | 3,739 |
| 16-bit count | 69,013 | 6 | 69,019 |
| 32-bit count | 3,477 | 6 | 3,483 |
| 64-bit count | 3,477 | 7 | 3,484 |
| Total | 79,700 | 25 | 79,725 |

The correct corpus contains all 256 selected 8-bit values and all 65,536 selected 16-bit values. The verifier reconstructs these two complete sets from actual recorded calls. This is exhaustive coverage of the selected count domains; it is not exhaustive coverage of every physical 32-bit C argument or every 64-bit HIA argument. Coverage of the 32- and 64-bit count domains remains finite.

The preserved corpus also exercises raw carrier bits, unused upper C argument bits, zero and all-one values, single-bit values, boundary patterns, and generated full-width inputs. The manifest distinguishes three inventories: raw HIA values, converted C argument values, and values within the counted domain. This avoids confusing the valid 32-bit C input of `hweight8` or `hweight16` with its smaller mathematical count domain.

The original independent oracle counts bits individually, separately from the parallel-mask arithmetic in HIA and Linux C. The additional transport preflight can also compare with Python's integer bit count, but synthetic observations are labeled as such and do not replace actual target calls.

## Compiled incorrect subjects

The original 24 mutation tuples are read as literal data from the exact preserved source test, whose full identity is pinned. Each variant changes only its declared function body. All other functions remain byte-for-byte identical, and all four exports are compiled, linked, admitted, and stack-checked in every module. Each historical wrong witness retains its original input and expected wrong result.

The additional `hweight64-return-plus-u32-limit` variant adds `4,294,967,296` to the 64-bit count result. Its zero-input witness must return exactly `4,294,967,296` through the HIA FFI while the correct original C returns zero. The driver does not coerce the wrong HIA result into the C domain.

The correct module and twenty-five wrong modules form a 26-module inventory. The planned build therefore records 78 original compiler attempts and completions, 26 native gates, and 104 export stack proofs. Incorrect source behavior is tested by actual compiled calls; changed saved-observation controls are a separate verification layer.

## Native execution and complete observations

One scalar worker executes the entire plan with a 900-second bound declared before freezing the source. Its exact argv, worker PID, parent PID, exit status, result path, and stdout/stderr identities are retained and verified. All 26 HIA libraries and the single original-C library remain open throughout the worker's execution.

Each call starts with the execution-audit boundary guard. The loader checks the complete sealed file and loaded `.text` immediately before and after each invocation. Both the original raw HIA argument and the separately converted C argument are recorded. Every correct and wrong-subject case invokes the correct original C function; C expectations never inherit the deliberately wrong HIA model.

If the complete campaign passes, it contains 79,725 HIA calls and 79,725 original-C calls, with 318,900 ordered attempt/return events. The report derives per-entry counts, distinct selected domains, raw/converted/counted inventories, zero and maximal-count cases, unused C upper-bit cases, full-width carrier cases, actual return limits, and wrong-subject observations from the retained journals.

The verifier checks canonical row shape and exact index, case label, entry, variant, argument count, actual signature, full return value, complete loaded-code binding, and adjacent attempt/return events. Missing, extra, reordered, narrowed, or type-confused observations fail validation. Reports must refer to the campaign-local worker and reference paths and share exactly the same bound build/reference reports.

## Changed saved-observation controls

There are 96 changed-observation controls: 64 record controls and 32 event controls. Every control starts from a retained witness, must actually change its canonical observation, and must be rejected by the saved verifier. No changed control is executed as native code.

Common controls change indices and labels, replace the export or variant, remove calls, alter raw argument words, add or remove arguments, substitute signatures, change integer results to booleans or negative values, exceed the unsigned 64-bit domain, replace complete code bindings, and narrow the wide wrong result.

For every width, additional controls preserve a distinct repeated label, alter the full raw carrier, corrupt the correct C parameter conversion, swap the C argument or return ABI, change the mathematical result, and inject invalid returns. The 8- and 16-bit controls specifically remove the valid unused upper bits from a recorded 32-bit C argument; that altered transport must be rejected despite an unchanged mathematical count. The 64-bit controls separately test the full argument, LP64 return declaration, and physical unsigned 64-bit return bound.

The corresponding event controls independently change the invocation and return journal, including missing returns, extra fields, noninteger indices/arguments, per-entry signatures, return-type labels, and full-width values.

## Execution-audited saved replay

Saved replay is a separate mode. It installs the unchanged replay guard before verification, denies library loading and target entry paths, and admits only the exact original static-decoder command over the immutable linked `.text` files. A successful replay records exactly 52 decoder processes: all 26 modules checked once at the campaign level and once inside the saved worker verification.

These 52 complete-module decodes are distinct from the 104 per-export stack proofs. No source compilation, native admission gate, subject call, original-C call, library load, or guest execution is permitted during saved replay. The audit journal and receipt record every allowed decoder process and any attempted rejection; success requires zero rejected attempts and a completed inactive guard.

Build and replay bind the complete source closure, including the native driver, both catalogs, original author and retained inputs, original C helper/lock/tests, non-Python prelink source, stack policy, disjoint-toolchain dependencies, qualified sealed loader/replay boundary, documentation, workflow, and compiler-capsule restoration entry. Existing shared helpers are not edited.

## Run the complete qualification

The ordinary qualified compiler capsule is restored by the existing restorer. Use a fresh output path for every stage; the driver refuses to overwrite outputs. These commands illustrate a new run, not a claim that execution has occurred:

```bash
/usr/bin/python3 -I -S -B tools/author_linux_hweight_v2.py
/usr/bin/python3 -I -S -B tests/test_linux_hweight_v2_cases.py
/usr/bin/python3 -I -S -B tests/test_linux_hweight_v2_reference.py
/usr/bin/python3 -I -S -B tools/run_ext2_dir_fd_stat_enumeration_v1_ci.py \
  --restore-tools --output /tmp/hweight-v2-tools
/usr/bin/python3 -I -S -B tests/test_linux_hweight_v2_native.py --build \
  --core-compiler /tmp/hweight-v2-tools/qualified-tools/core/native-compiler-rebuilt-2 \
  --disjoint-compiler-dir /tmp/hweight-v2-tools/qualified-tools/disjoint \
  --output /tmp/hweight-v2-build
/usr/bin/python3 -I -S -B tests/test_linux_hweight_v2_native.py \
  --run /tmp/hweight-v2-build/report.json --output /tmp/hweight-v2-native
/usr/bin/python3 -I -S -B tests/test_linux_hweight_v2_native.py \
  --replay /tmp/hweight-v2-native/report.json --output /tmp/hweight-v2-replay
```

The dedicated workflow retains the complete source/model/reference checks, original-tool build, native campaign, saved replay, and success/failure artifacts. Push and pull-request filters must match every exact source dependency plus the single original compiler-capsule glob; the driver verifies both lists. Unrelated README, root Makefile, and later component changes do not trigger this workflow unless they become an explicit dependency.

## Evidence and limits

A published validation bundle records the actual stage counts and timings, complete original compiler and gate outputs, all 26 linked subjects and export stack proofs, both fresh original-C libraries, every raw scalar observation and event, changed-control results, replay execution audit, source snapshots, original tool restoration, and independent file-only readback. Historical failures or environment recovery, when present, retain their original records and are labeled separately from successful final qualification.

The original tools and reports can bind absolute paths. Retaining their complete bytes is distinct from proving portable restoration at another location. A validation receipt must not claim fresh-location restoration without actually completing it. No result from this component implies alternative-configuration execution, default kernel adoption, or closure of the full Linux rewrite.

If the complete archive exceeds the publication transport limit, delivery may use deterministic ordered parts no larger than 8,388,480 bytes. The part manifest binds every part and the one logical archive's size and digest. Reassembly must be read back byte-for-byte against that original archive before publication. Splitting storage does not repack, regenerate, or alter any qualified recording.
