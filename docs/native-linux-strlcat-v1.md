# Native HIA Linux strlcat

`src/linux_strlcat_v1.hepta` implements truncating concatenation over a readonly source and an exclusive mutable destination. Its single export uses `(source:readbuf, destination:mutbuf, capacity:u64)`. The compiled closed object contains 3,665 text bytes and 352 metadata bytes, with no imports or external relocations. Two original disjoint-view compilations agree byte for byte, and the original native prelink gate admits the object.

## Behavior

The return value is the original destination length plus the complete source length, including source bytes omitted by truncation. At most `capacity - original_length - 1` source bytes are copied, followed by a NUL. Bytes beyond that NUL remain unchanged. Source and destination scans, view shapes and the complete write span are admitted before any store.

The capacity retains all 64 bits, includes the final NUL and must be positive and no larger than the destination view. The original destination NUL must occur before capacity; the source NUL must occur within its readonly view. Both view lengths must fit `INT64_MAX`. Refusal returns sign-extended `-256` and leaves the destination unchanged. This checked helper maps Linux's invalid `dsize >= count` BUG_ON case to an ordinary refusal. It is a bounded API adaptation; valid Linux calls retain their return and complete-buffer semantics.

The contract requires disjoint roots, a stable source and exclusively mutable ordinary memory. Byte alignment is unrestricted. MMIO and concurrent writers are outside this component contract.

## Executed qualification

| Campaign | Actual observations |
| --- | ---: |
| Native HIA ordinary calls | 4,342 |
| Exact pinned Linux C comparisons | 2,440 |
| Protected-memory and NULL-backed shape calls | 146 |
| Separately compiled incorrect implementations | 4 |
| Saved-data replay tests | 17 |

The C reference extracts the exact `strlen` and `strlcat` definitions from the locked Linux `lib/string.c`; undefined BUG_ON inputs are exercised only as HIA refusals. Every native and oracle return, full source, full destination and surrounding guard byte is retained. Protected cases use readonly source mappings and real PROT_NONE pages directly after both logical views. NULL-backed cases establish early shape/count refusal without reading payload memory.

Cases cover all 255 nonzero byte values, source/destination lengths around zero and exact capacity, truncation with no append space, preserved suffix bytes, unterminated views, every byte alignment, 64-bit capacity extremes and roots through 65,536 bytes. Incorrect implementations return copied length, write a nonzero terminator, reserve one extra byte or write to the wrong destination positions. Each actual incorrect return and complete destination agrees with a separate explicit expectation.

Saved replay cannot compile or load the subject. It reconstructs every original observation, checks the complete native build and original stack policy, and rejects altered roots, C observations, protected returns and counts even when record identities are recomputed. Boolean/integer and integer/float substitutions are rejected by strict JSON comparison.

The linked machine-code body bound is 2,168 bytes; the unchanged `3 * (body + 8) + 4096` rule requires 10,624 of the original 65,536 stack bytes. The [complete evidence capsule](../validation/native-linux-strlcat-v1-20261228/README.md) retains the campaign and all four incorrect implementations.

## Reproduction

```sh
make test-linux-strlcat-v1-native \
  HIA_PRIMITIVES_CORE_COMPILER=/absolute/tools/profiles/core/native-compiler-rebuilt-2 \
  HIA_PRIMITIVES_DISJOINT_DIR=/absolute/tools/profiles/disjoint \
  LINUX_STRLCAT_NATIVE_OUTPUT=/absolute/fresh/strlcat
make verify-linux-strlcat-v1-native test-linux-strlcat-v1-replay \
  LINUX_STRLCAT_NATIVE_OUTPUT=/absolute/fresh/strlcat
```

The dedicated workflow restores the qualified compilers and executes the same native and saved-data campaigns. Default-kernel callers and whole-Linux acceptance remain separate integration work.
