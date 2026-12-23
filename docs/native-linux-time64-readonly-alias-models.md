# Independent time64 read-only alias models

This module supplies model cases for four ordinary exports: native_linux_timespec64_compare_v1, native_linux_timespec64_add_safe_v1, native_linux_timespec64_add_v1, and native_linux_timespec64_sub_v1. Both input views normally contain 16 bytes. Compare writes 8 bytes; the other three exports write 16 bytes. Their existing contracts allow overlapping read-only inputs and require the mutable output to be exclusively owned and disjoint.

This is a source and pure-model increment. It does not compile, decode, load, or call a native object. It does not qualify an existing native campaign or change either ABI.

## Interface

Import tests/linux_time64_readonly_alias_cases.py in a correctly staged tests directory and iterate selected_cases(). Each row contains schema, id, entry, family, tag, nominal_delta, groups, and views.

The groups tuple contains exactly two physical allocations:

1. shared-readonly: stable input payload, shared by logical arguments 0 and 1.
2. independent-output: exclusively owned output payload for argument 2.

Each group records immutable prefix, payload, and suffix byte strings, a base_alignment, and its mutable flag. The physical byte string is prefix + payload + suffix. Prefix length is 32 + base_alignment; suffix length is 32. Physical allocation bases must be aligned to 8 bytes. base_alignment therefore describes the payload's address modulo 8, not every view's address.

Each of the three views records its group index, payload-relative offset, length, and access. Both input views use group 0. Output uses group 1 at payload offset 8, leaving additional before/after output payload bytes that must remain unchanged. The output group's alignment is independent of the input alignment.

The reference exposes:

- validate_case(case): validates harness geometry, including complete in-bounds physical spans and the independent mutable output group. Invalid geometry raises ValueError; it is not a modeled native errno.
- geometry(case): returns per-view allocation offsets, per-view modulo-8 addresses under the aligned-base contract, actual overlap length, same-start/same-view relations, and full allocation sizes.
- bindings(case, allocation_bases): validates two actual or explicitly synthetic aligned u64 bases, rejects overlapping physical allocations and address overflow, and returns the six pointer/length ABI words. A later native harness must supply and record actual allocation addresses.
- materialize(case): creates two whole Python bytearrays and three memoryviews. The two readonly memoryviews have the same underlying object. Output has its own underlying object.
- expected(case): runs the appropriate pinned independent integer model on those memoryviews and returns exact return_u64, both complete groups_before/groups_after, and geometry.
- wire_record(case): returns JSON-safe model evidence with exact integer return words and hexadecimal whole physical groups.
- input_paths() and check_pins(root): enumerate the nine source/document/ABI inputs and bind the five preexisting inputs by complete Git blob bytes.

No model address is claimed to be an observed native pointer. The model tests use explicit synthetic bases. In particular, input base alignment 1 and view offset 7 produce view alignment 0. Offsets 8 can produce equal alignment with different addresses. Later observations must keep these distinctions.

## Coverage

The deterministic matrix includes exact aliases and both argument orientations of partial overlaps at offsets 1, 7, 8, and 15. Input payload base alignments are 0 and 1; output payload base alignments are 3 and 4. The physical bytes are authored once and views are sliced from them. Two incompatible logical byte strings are never independently overlaid onto shared storage.

Cases include canonical values, nanosecond carry, negative and noncanonical nanoseconds, signed64 field extrema, field overflow, normalization overflow, full-word cancellation, and maximum signed seconds plus one nanosecond. Deliberately wrong view lengths are 0, 15, 17, and 32 at each argument. Shape cases retain actual lengths and actual overlap geometry, including zero overlap for empty views; they are not counted as successful full-shape alias calls.

Expected results come from the unchanged independent integer models, not from HIA, an author function, a compiler, or recorded native output. Pure controls additionally establish independent mathematical facts: canonical compare(x,x) has zero output, subtract(x,x) normalizes to zero across full signed64 input fields, and exact-alias addition corresponds to checked doubling. Other controls distinguish saturation from checked overflow and preserve maximum-second-plus-one-nanosecond results.

Both complete physical allocations are compared. The readonly allocation, all prefix/suffix guards, and the output payload outside its logical view must stay unchanged. Every EINVAL or EOVERFLOW preserves both whole allocations. Expected comparison output data and function return status remain separate.

The finite matrix is not exhaustive over all pairs of signed64 values. It covers the declared geometry and chosen arithmetic boundaries. Native alias coverage remains pending until an authorized harness actually allocates each group once, derives both input addresses from it, calls the four exports, and compares these complete physical roots.

## Immutable sources

Source checkpoint: 70d0e264ef2d76b08e4a5b435143820f7a07fea3.

- tests/linux_time64_values_v1_reference.py: 9bdc7e2bb42c72da237fe2ab019600df3a2a65c4.
- tests/linux_time64_arithmetic_v1_reference.py: b74db5db9d49c0d237947c191a9decf9097c567a.
- tests/linux_time64_arithmetic_v1_cases.py: a0b064f06fdca4b3d4d853df65467ebd6f4501d2.
- compatibility/native-linux-time64-values-v1-abi.json: 353a7290db84ca9643426118e49bbe8f3e56b925.
- compatibility/native-linux-time64-arithmetic-v1-abi.json: 1ec6289af9e9c788eb804f0226ad011cb31f12b5.

The original arithmetic cases are retained as read source provenance; new alias cases do not import or rerun that separate corpus. The only arithmetic evaluators imported are the two pinned independent reference modules.

## Model-only invocation

From a staged checkout containing the nine declared inputs:

    python3 -I -S -B -c 'import runpy,sys; sys.path.insert(0,"tests"); runpy.run_path("tests/test_linux_time64_readonly_alias_models.py",run_name="__main__")'

The captured execution uses an outer audit barrier that rejects child processes, sockets, and ctypes before importing project modules, and checks every declared file's bytes and mode before and after. No existing native harness is imported. Reports count unique model vectors separately from native executions, which remain zero.
