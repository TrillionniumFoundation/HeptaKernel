# CAS32 kernel compiler profile

The isolated `hepta.hia.program.kcas32.v1` profile adds a four-byte compare-exchange primitive for the Linux atomic32 component. Its complete native provider qualification has passed: three compiler generations reached fixed points, the correct generated primitive passed its native observer, and both erroneous-machine controls were detected. The atomic32 component is the next consumer qualification gate.

## Instruction and caller contract

`x86.atomic.cmpxchg32` accepts a 64-bit target address and the low 32 bits of expected and replacement words. The target is live, owned, writable coherent RAM, aligned to four bytes. A locked DWORD compare-exchange touches exactly four bytes and returns the observed old32 value zero extended to the HIA u64 wire representation. The generated sequence checks the low address bits and reaches `ud2` before the target access when alignment is invalid. The explicit `mov eax,eax` normalization also covers a successful comparison with tagged upper input bits.

The profile has its own tag and operation admission. Existing CAS64 admission remains restricted to the existing kernel profile. Region ownership, arbitrary raw-address validity, a general Linux memory-model result, and production runtime integration require their own proofs and tests.

## Source capacity blocker resolved

The initial candidate contained 10,105 operations and exceeded the unchanged 10,000-operation capacity. The original constant builder already caches constants, so a duplicate-constant pass did not reduce this count. The accepted transformation packs only consecutive literal byte-emission statements of the same output state and indentation into the existing `emit_bytes` helper, with at most eight little-endian bytes per packed call.

The transformation covers 44 runs, replacing 164 individual calls with 48 packed calls. Candidate size falls to 9,931 operations, with 138 functions and 1,938 blocks. The existing limits of 10,000 operations, 192 functions and 2,048 blocks are unchanged. The original `emit` and `emit_bytes` helpers remain byte identical: the insufficient-capacity path still emits in byte order and preserves its original prefix and trap behavior.

Actual source authoring attempt 05 returned `AUTHOR_ONLY_PASS`. The 596,554-byte candidate has SHA-256 `121752507df5cf33147fd655b12e167c8ecaae79ce9b53d52c415b351a9e338a`. Its original kernel baseline is restored exactly after generation. Generation uses the pinned upstream Python source manifest, Core verification and assembly round-trip validation.

```sh
python3 -I -B tools/author_hia_kernel_cas32_v1.py \
  --upstream-root /absolute/path/to/pinned/Hepta \
  --output /absolute/fresh/path/cas32-authored
```

## Retained source evidence

The [author-only publication manifest](../validation/kernel-cas32-author-only-20261231-a10c/publication-manifest.json) binds the final overlay, author and upstream manifest, plus the original author report, emitter packing trace, process streams and archive index. The complete archive retains 89 regular files and 4,131,445 uncompressed bytes. Its compressed SHA-256 is `fea8c0afab52546bfd0996dc4d5bb306ee2be9942b291a3a848718c155f54146`.

[Earlier terminal observations](../validation/kernel-cas32-author-only-20261231-a10c/earlier-author-observations.json) preserve the import and capacity failures. Their original local report directories were lost during executor resets; these observations are identified as surviving transport records. Attempt 05 is a new, separately preserved source run.

The author-only checkpoint records zero HIA compiler invocations, C compilations, native subject invocations and guest executions. The already retained CAS32 observer and pure reader provide the next test interface. Its synthetic reader regression is data validation and contributes no native execution count.

## Qualification sequence

The provider qualification must retain three native compiler generations and their raw images, deterministic probe outputs, preserved CAS64 and legacy output, the 26 refusal fixtures, independent assembly/disassembly checks, the correct native observer and both faulty machine controls. Consumers must admit the complete provider using a relocatable, read-only `validate_compiler(directory)` that rechecks original bytes and raw observations without invoking a compiler or subject.

The [atomic32 component](linux-atomic32-core-v1.md) then uses this provider for its own build and original-Linux-C comparison. A successful provider qualification alone does not establish the 23-interface component result. Full Linux acceptance remains `HOLD`.

## Frozen qualification entry and consumer API

The separate qualification entry is now source complete. It retains the original kernel compiler, lock and helper as the seed; it does not select CAS32 as the default compiler. The first source-complete qualifier was 71,211 bytes with SHA-256 `21df56b399a7dc7ff3d66c3cf49ef1932b3fe460973570545d851746e683bc7d`.

Run the standalone entry from the repository root:

```sh
make -f tools/kernel_cas32_v1.mk qualify \
  CAS32_UPSTREAM_ROOT=/absolute/path/to/pinned/Hepta \
  CAS32_SEED_COMPILER_DIR=/absolute/path/to/qualified/kernel \
  CAS32_SEED_QUALIFICATION_ROOT=/absolute/path/to/kernel/qualification/source \
  CAS32_OUTPUT=/absolute/fresh/path/cas32-provider
```

The upstream checkout is pinned to Hepta commit `565ee9bb13c06e6aaf748611747617379b76c4c2`. The seed must pass the original kernel validator and match its pinned compiler, candidate and three raw images. The output directory must be new and outside all input directories.

A successful provider run requires 42 actual HIA compiler processes: three compiler generations, three raw images, repeated one-operation and two-operation probes, preserved CAS64 and legacy output comparisons, 26 refusal fixtures, old-seed refusal of the new profile, and the one-byte-over source limit. It also requires three C links, three observer processes and three independent data-reader processes. These are required gates, not execution claims for this source checkpoint.

Every command retains its exact argv, executable identity, environment, stdin, stdout, stderr and terminal state. The pure validator binds the historical command records to the retained source and outputs. It checks the full single-probe `.text`, its exported `f0` symbol and the linked read-execute load mapping before each observer invocation and again during admission. The exact two faulty machine objects are reconstructed from the original object: missing zero extension and missing alignment guard.

The source-level consumer API is:

```python
from pathlib import Path
# Import this exact frozen module using a regular source file, without .pyc fallback.
result = qualifier.validate_compiler(Path("/absolute/path/to/cas32-provider"))
assert result["status"] == "PASS"
assert result["new_compiler_invocations"] == 0
assert result["new_native_subject_invocations"] == 0
compiler = Path("/absolute/path/to/cas32-provider") / result["compiler"]["path"]
```

`validate_compiler(directory)` is a read-only data check. It can be imported from a standalone copy of the frozen module. Its reader and overlay come from the provider's pinned `inputs/` subtree; admission does not depend on the caller's repository root or launch an executable. It returns provider-relative `compiler`, `qualification_report` and `evidence_index` identities, each with `path`, `bytes`, `sha256` and `git_blob_sha1`. The separate `compiler_sha256` field remains available for consumers.

The complete provider directory must be copied with file modes preserved. Admission checks the full file inventory, all source pins, seed evidence, compiler/raw fixed points, command chain and raw observer data. Saved reader semantics are compared in full; historical absolute paths and their original 0600 modes are checked separately from the relocated, sealed 0400 copies. No historical report is rewritten to make relocation pass. When an observer started but no complete raw-data result is available, the run retains an unknown return count and fails qualification.

## Actual qualifier data controls

The [source checkpoint manifest](../validation/kernel-cas32-qualifier-source-20261231-a10c/publication-manifest.json) preserves the final qualifier, standalone Make entry, contract, data-test driver and the complete new raw test package.

The final source passed three synthetic helper acceptances, 18 data/admission rejections and four optimization refusals. The acceptances cover both linked ELF kinds and the historical-to-relocated reader comparison. The rejections cover mismatched entry offsets/sizes, duplicate or changed subject bytes, writable load mapping, object/load-time text relocation, invalid/truncated ELF, changed reader counts/custody, and unqualified provider records. Both author and qualifier reject `-O` and `-OO` before creating a requested output directory. The standalone validator import and AST parse also passed.

This is a new source/data verification run, with zero HIA compiler invocations, zero C compilations, zero CAS32 subject invocations and zero guest executions. Earlier local frontend records were lost with an executor reset; the new records are not represented as recovery of that earlier run. Native provider and atomic32 component results remain separate gates, and full Linux acceptance remains `HOLD`.

## Fixed-probe disassembly correction

The [first actual local attempt](../validation/kernel-cas32-local-attempt-r1-20261231/README.md) completed 42 HIA compiler processes and reached the independent encoding checks. Its original result remains FAIL, before any C link or native observer. The checker treated the ABI return-buffer store as another access to the atomic target because both instructions use RDX at different points in the function.

The [repair](../validation/kernel-cas32-probe-disassembly-repair-v1-20261231/publication-manifest.json) binds the complete 197-byte one-operation probe and its contiguous disassembly. It checks the saved RSI return-buffer pointer, target-pointer load and later return-buffer reload before admitting the single result store. Additional target accesses, a changed saved pointer, a target reload disguised as a result pointer and inconsistent disassembly remain refused. This is a fixed-probe check, not a general register-liveness analysis.

The revised qualifier is 73,353 bytes, SHA-256 `329e819606aae92354b3d179e79b813a7a50f0050f18219c190d893dda0f4a79`. Source outside this checker and its fixed probe bytes is unchanged. Pure saved-data checks accepted the original and relocated logs and rejected ten incorrect fixtures, both standalone and after integration. These repair checks executed no compiler or native subject. The subsequent complete native qualification is recorded below.

## First qualified native provider

The [complete r2 publication](../validation/kernel-cas32-qualified-local-r2-20261231/README.md) preserves the passing provider, all original inputs and the full command history. The corrected qualifier completed 42 actual HIA compiler processes, three C links and three native observer processes. The correct generated CAS32 primitive returned 8,528 times. The missing-zero-extension and missing-alignment-guard controls returned 6 and 337 times respectively before their recorded failures; both were independently read back as CONTROL_REJECTED_PASS. These are executed counts, distinct from the earlier synthetic reader fixtures.

The qualified compiler is 875,055 bytes with SHA-256 `cf241525bbb6aee70e9ed0bd51efaed133abae8df6c412a2418b23ad1ff27c05`. Its fixed-point raw image has SHA-256 `4ff093b723846b8515dbe20029231b05d7ef87551b5a99cbdfd3532bf97e98fb`. The original kernel seed was admitted from retained evidence without a new bootstrap. The complete provider passed a fresh read-only `validate_compiler` admission with no new compilation or native execution.

The archive retains 1,852 regular files and 90 directories, preserving every original byte and file mode. Its 25 checked parts reconstruct 1,222,560 bytes with SHA-256 `2130039eb9d0876d1e79fb5f41ddf7e50df97365c6dc3c30813b22839c805630`. It includes the generated compiler, raw images, original inputs, all linked observers, complete raw observations and process records. The earlier r1 failure remains unchanged.

Provider qualification closes the isolated CAS32 compiler and primitive gate. The atomic32 component, refcount consumers, runtime adoption and guest execution remain separate gates. The existing default kernel lock is unchanged and full Linux acceptance remains HOLD.
