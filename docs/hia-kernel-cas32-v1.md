# CAS32 kernel compiler profile

The isolated `hepta.hia.program.kcas32.v1` profile adds a four-byte compare-exchange primitive for the Linux atomic32 component. The source authoring checkpoint has passed. Compiler self-rebuilds, execution of the CAS32 observer, and atomic32 component qualification are the next executable gates.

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
