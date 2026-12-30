# Original-C qualification of the preserved integer square roots

This additive path binds the existing `src/linux_int_sqrt_v1.hepta` and its complete labeled corpus to an actual original-C comparison. It keeps both HIA exports, the old author and the independent binary-search oracle unchanged. The new author, ABI, C reference, native driver, model checks and exact-dependency CI describe a component qualification procedure. Source/model checks alone are not native qualification. Actual terminal results belong in a separate validation receipt.

## Scalar value and ABI

For the selected unsigned input `x`, the mathematical result is the largest nonnegative integer `r` satisfying `r*r <= x`. The preserved Python oracle searches candidate roots with unbounded-integer square comparisons. It does not reproduce the HIA/Linux shift-and-subtract loop.

| HIA export | HIA physical arguments | Original-C wrapper | Actual C argument / result |
|---|---|---|---|
| `native_linux_int_sqrt32_v1` | One complete raw `u64` word | `oracle_int_sqrt32` | `unsigned int` / LP64 `unsigned long` |
| `native_linux_int_sqrt64_v1` | One complete raw `u64` word | `oracle_int_sqrt64` | Original `u64` / original `u32` |

Both HIA exports return complete `u64` words. The 32-bit selected-value export normalizes its input to the low unsigned 32 bits. Its C bridge uses `ctypes.c_uint32` and returns `ctypes.c_ulong`; under this actual LP64 profile the latter occupies eight bytes. The C wrapper promotes the selected input to the original `unsigned long int_sqrt(unsigned long)` interface. Its correct mathematical results lie from zero through 65,535.

The 64-bit export retains every input bit. Its C bridge uses `ctypes.c_ulonglong` for the original unsigned-long-long `u64` typedef and `ctypes.c_uint32` for the return. The original LP64 inline `int_sqrt64` calls original `int_sqrt` and casts the result to `u32`. Correct results lie from zero through 4,294,967,295. This is real LP64 execution of both selected domains, not an ILP32 build or execution claim.

Zero and one are admitted values. Results are integer data, not booleans or error codes. Before each actual call, the driver checks the configured function's `argtypes` and `restype` against its entry-specific declaration. Every observation retains the raw/converted argument, entry, signature, actual return and complete loaded-code identity. Every attempt event also retains the signature; return events retain the declared actual result type. The saved verifier rejects type tags, entry substitutions, booleans, signed interpretations, extra/missing arguments and incorrect narrowing.

## Preserved source and original Linux reference

The old HIA remains 2,668 bytes with SHA-256 `1dbe4c548de3912efe000a15180dc6544de6aac41891359d63d4250764ef2549`. It contains two complete scalar functions. Each uses its own fixed initial power, shift/subtract loop and result word. The existing author, source corpus, native corpus and independent oracle are individually pinned by the new author; their old closure is retained.

The C reference pins Linux commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. It uses unchanged regions from `lib/math/int_sqrt.c`, the LP64 inline `int_sqrt64` in `include/linux/math.h`, the original generic `generic___fls` implementation and original `__fls` mapping. Original unsigned typedefs and the relevant original compiler attributes are retained. The dedicated lock records full original-file identities, selected offsets, exact region bytes and configuration. The frozen helper binds the wrapper bytes and its explicit type bridge.

The reference builder compiles a no-libc shared library twice using its recorded compiler, flags, environment and dependency outputs. It checks identical complete files/text, exactly the two declared exports, no undefined imports and no `DT_NEEDED`. Its provenance verification reads saved files without executing the reference. The final native campaign creates its own fresh C pair; a separate preliminary C build is not substituted for campaign proof.

## Complete original corpus and eight real wrong subjects

The native plan consumes every row from `tests/linux_int_sqrt_native_cases.py` without deduplication or reordering. It retains all 15,362 original labels, with 7,681 rows for each entry, including repeated raw and selected inputs. Complete original and losslessly adapted row digests, per-entry raw/selected-value cardinalities and repeated-row counts are bound to each campaign. Preserving repeated inputs also preserves their distinct labels and positions.

The finite corpus covers original boundary, small-domain, square-neighbor, power-neighbor, raw and high-carrier cases. It is not exhaustive over either entire argument domain. Eight additional witnesses invoke eight separately compiled wrong modules:

- Omit the 32-bit input normalization.
- Truncate the 64-bit input to 32 bits.
- Start with a power that is too small, independently for each entry.
- Use a strict comparison at the subtraction decision, independently for each entry.
- Add one to the returned root, independently for each entry.

The last 64-bit wrong witness returns 4,294,967,296. HIA observations must retain that complete `u64`; the driver must not narrow it to the correct original-C return type. Both HIA functions remain present in every compiled module and both receive complete export-stack checks. Each wrong module is called only at its declared safe distinguishing entry. Original C always runs the correct original function for that witness.

The plan therefore requires 15,370 HIA calls and 15,370 actual C calls, 7,685 per entry on each side. Successful execution would produce 61,480 attempt/return events. These are required plan counts; a source/model check alone does not establish that they have run.

## Original tools, process and code observations

The builder accepts the original qualified core compiler and disjoint compiler directory. Every correct/wrong module is compiled twice by the subject compiler and linked through the original compiled gate. An execution audit records each original compiler attempt before completion. Nine modules require 27 compiler processes, nine gate calls and eighteen complete export-stack proofs under the unchanged 65,536-byte policy. A failed attempt remains distinct from the count of successfully completed modules.

Both public exports consume one physical word, within the original six-word public limit. The driver binds the complete transitive source closure, original compiler qualification, non-Python prelink source, original disjoint inputs, stack policy, decoder and unchanged sealed-loader/replay support. Full source snapshots preserve modes and bytes. Every compiled object, metadata record, gate workspace, linked library, decoded stack graph and process output is retained.

One isolated scalar worker loads nine sealed HIA libraries and one separately built original-C library. All remain open through the worker. Each call verifies the complete original file, sealed file, seal mask and loaded text before and after entry. The observations are gzip-compressed complete scalar rows; a separate uncompressed journal retains all attempts and actual returns. No target result is replaced by the model's answer.

The verifier binds the exact worker command, PID/parent PID, stdout/stderr, successful exit, 300-second timeout and stopped process group. Build and reference identities must match across campaign and worker. Exact campaign-local report/journal paths are required; independently valid foreign reports cannot be substituted. Complete artifact inventories and source/runtime identities are reread.

There are no captured buffers, result views, aliases, pointer projections, guard pages or retained mutable application state in this scalar interface. The driver does not manufacture memory-ownership coverage for it. Repeated original scalar stimuli remain independently labeled calls, not a mutable-state history.

## Saved verification boundary

The saved verifier uses the preserved independent model and compares all actual scalar words and results. It separately totals each entry, C return type, selected-zero/one inputs, perfect squares, high raw carriers and out-of-`uint32` wrong results. Correct HIA roots must equal actual original-C results within the selected domain. Wrong HIA values must match their declared distinguishing model while original C stays correct.

Fifty-five saved-observation corruptions exercise labels and repeat labels, row/entry/variant identities, missing calls, raw and selected operands, arity, per-entry argument/return signatures, numeric and boolean result substitutions, signed/wide C returns, wrong-HIA narrowing, complete code identities and fourteen exact event changes. Every corruption must change a saved observation and be rejected. Mutated arguments are never executed.

Audited replay permits only the fixed trusted static decoder over bound immutable HIA text. Each complete module is checked at campaign and worker levels, producing eighteen decoder subprocesses for nine modules. The audit must finish inactive, completed and with zero rejected attempts. Target library loading and native entry have first-line replay guards. No compiler, target call, new target library or guest execution is allowed during saved replay. Decoding is recorded separately from target execution.

## Running the complete procedure

Use a fresh output directory. Existing build, worker, reference and replay directories are never overwritten. Run from the repository root on Linux x86-64 with the verified LP64 ctypes widths. The original tool restoration reads the pinned public capsule; it does not bootstrap replacement tools.

```bash
set -euo pipefail
work_root=/absolute/path/to/new-int-sqrt-validation
mkdir -m 700 "$work_root" "$work_root/temporary"
export TMPDIR="$work_root/temporary"
/usr/bin/python3 -I -S -B tools/author_linux_int_sqrt_v2.py
/usr/bin/python3 -I -S -B tests/test_linux_int_sqrt_v2_cases.py
/usr/bin/python3 -I -S -B tests/test_linux_int_sqrt_v2_reference.py
/usr/bin/python3 -I -S -B tools/run_ext2_dir_fd_stat_enumeration_v1_ci.py \
  --restore-tools --output "$work_root/tools"
```

```bash
/usr/bin/python3 -I -S -B tests/test_linux_int_sqrt_v2_native.py --build \
  --core-compiler "$work_root/tools/qualified-tools/core/native-compiler-rebuilt-2" \
  --disjoint-compiler-dir "$work_root/tools/qualified-tools/disjoint" \
  --output "$work_root/build"
```

```bash
/usr/bin/python3 -I -S -B tests/test_linux_int_sqrt_v2_native.py \
  --run "$work_root/build/report.json" --output "$work_root/native"
/usr/bin/python3 -I -S -B tests/test_linux_int_sqrt_v2_native.py \
  --replay "$work_root/native/report.json" --output "$work_root/replay"
```

The driver has a private worker mode used only by the campaign launcher. Running the normal `--run` command retains the actual worker process evidence and fresh original-C build. Calling a helper model or direct entry independently does not replace that campaign.

The dedicated workflow is named **Native HIA Linux integer square root original C**. It runs source/model/provenance checks, original-tool restoration, all nine module builds, complete scalar execution and audited saved replay. Both push and pull-request filters are exactly the complete `source_paths()` set plus `validation/native-ext2-dir-fd-stat-enumeration-v1-20261222/objects-r3/**`. The workflow itself belongs to that set. No unrelated Make/README paths or broad source/test/tool globs trigger duplicate qualification. The driver verifies these event lists against its own full closure before building.

CI uploads the complete output directory on success or failure, including raw objects, graphs, all C compilations, source/tool snapshots, process streams, code observations and audit logs. Cancellation is disabled for a running same-ref qualification. A retained failure remains evidence; repairs use fresh output paths and bind their new source identities.

## Scope of a successful receipt

A passing receipt qualifies this fixed component and exact native corpus against the selected original LP64 C implementation. It does not establish full Linux acceptance, default-kernel adoption, a boot/guest path, ILP32 execution, exhaustive input-domain equivalence or an instruction-level identity between different loop schedules. The complete retained capsule is also distinct from a tested relocation to arbitrary source/compiler/runtime paths. All such limits remain explicit in the final validation receipt.
