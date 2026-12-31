# Native HIA Linux atomic bit operations

This component supplies eight x86-64 Linux architecture bit-operation interfaces in HIA. It covers atomic set, clear and change, their old-bit-returning forms, and the acquire/release wrappers used with bitmap locks. It provides the bit-level update needed by resource bitmaps while retaining unrelated bits changed by other threads.

The implementation is `src/linux_atomic_bitops_v1.hepta`. The [machine interface](../compatibility/linux-atomic-bitops-v1-abi.json) binds its exact source and calling contract.

## Interface

All eight public functions use the System V AMD64 two-word interface `(nr: u64, base: u64) -> u64`. The first argument preserves the complete two's-complement representation of Linux's signed 64-bit `long nr`. The second is the aligned bitmap origin address.

| HIA export | Original Linux architecture helper | Result |
| --- | --- | --- |
| `f0` | `arch_test_and_set_bit` | Previous bit, exactly 0 or 1 |
| `f1` | `arch_test_and_clear_bit` | Previous bit, exactly 0 or 1 |
| `f2` | `arch_test_and_change_bit` | Previous bit, exactly 0 or 1 |
| `f3` | `arch_set_bit` | Zero, adapting the original void result |
| `f4` | `arch_clear_bit` | Zero, adapting the original void result |
| `f5` | `arch_change_bit` | Zero, adapting the original void result |
| `f6` | `arch_test_and_set_bit_lock` | Previous bit, exactly 0 or 1 |
| `f7` | `arch_clear_bit_unlock` | Zero, adapting the original void result |

The private address and mask helpers are not public exports. The address calculation uses arithmetic signed `nr >> 6`, an eight-byte word displacement, and bit position `nr & 63`. A negative index addresses a preceding word when the caller's owned allocation contains it.

The caller provides a complete, eight-byte-aligned, readable and writable unsigned-long word in ordinary coherent RAM, and keeps it allocated for the entire call. Concurrent access to that word follows the atomic protocol. The function performs no pointer-ownership check; a numeric address calculation is not an allocation or lifetime authority.

## Update semantics

Each core operation obtains a full-word observation with locked compare-and-exchange of zero with zero. It derives the replacement by OR, AND with the inverted selected mask, or XOR. A successful locked compare-and-exchange is the update's linearization point. On failure, the next iteration uses the full actual word returned by the failed attempt.

That retry rule matters when threads modify different bits in the same word: a stale replacement must not erase a competing thread's successful change. Old-bit results are computed from the word accepted by the successful CAS, not from the first observation. Repeated set and clear still perform their atomic operation and return the preceding bit.

The acquire/release wrappers reuse these locked operations, providing full x86 hardware ordering. The implementation's word access and ordering can be stronger than the original constant-index byte-operation specialization. The supported storage contract is a complete aligned unsigned-long bitmap word. Progress remains contention-dependent; the component does not promise a fixed retry count.

## Signed index and word-update invariants

Let `u` be the unsigned input word and let `s` be its signed two's-complement
interpretation. Write `s = 64q + r`, where `q = floor(s / 64)` and
`0 <= r < 64`. The selected mask is `1 << r`.

For a nonnegative input, logical shifting by six yields `q` directly.
For a negative input, the HIA address helper ORs that logical quotient with
`0xfc00000000000000 = 2^64 - 2^58`. The logical quotient occupies only the
lower 58 bits, so this OR is addition modulo `2^64`. Its result represents
`floor(u / 64) - 2^58 = floor((u - 2^64) / 64)`, exactly the required signed
quotient. Masking by 63 supplies the same remainder for either sign because
`2^64` is divisible by 64. Thus the numerical address is
`base + 8q` modulo `2^64`; the caller's ownership contract supplies the
separate requirement that this address names the valid selected word.

For any observed word `w` and selected mask `m`, the three replacements are
`w | m`, `w & ~m` and `w ^ m`. Each preserves every bit outside `m`.
The CAS accepts a replacement only while the memory word equals the exact
`w` used to construct it. A failed attempt supplies a fresh complete word
before the replacement is recomputed. Consequently a successful neighboring
bit update cannot be overwritten by a replacement based on an earlier,
different word. Even if an intervening sequence restores the same whole word,
the successful CAS still has its own valid atomic update point.

The return value is derived from `w & m` only after that CAS succeeds.
It therefore describes the bit immediately before the accepted update.
These arithmetic and transition invariants describe the HIA source algorithm;
the native campaign independently checks the compiled functions against
the original Linux implementation.

## Original Linux reference

The source lock is `gregkh/linux` commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`, the same baseline used by the repository's existing Linux atomic64 components.

The complete original headers, with their notices, are retained under `tests/linux_reference/atomic_bitops_v1_locked/`:

| Original path | Bytes | SHA-256 |
| --- | ---: | --- |
| `arch/x86/include/asm/bitops.h` | 11,342 | `90f9020b5b66d4d042cee0ed601133d77b27878fb2c839e8fe79fc36e58d7008` |
| `arch/x86/include/asm/rmwcc.h` | 1,362 | `648f796b6b047f14e3a7beb58d80793dd03b4e6d8c437ecbd5abcdfbd2f6a891` |
| `arch/x86/include/asm/asm.h` | 7,000 | `359a9534ee3233bf9104b971ad1e8abb9c5027d1e5283c63ee92eacf63122084` |
| `include/linux/args.h` | 1,021 | `7b9a0b517d98542fedb701fe867d1902db041c3d7c50f95cffabbf04a253d1fd` |

The comparison uses the original architecture function bodies and original RMW macros with an explicit LP64 host transport. Kernel instrumentation, alternate architecture implementations, and runtime image adoption remain separate integration work.

## Build and use

Check the generated source without invoking a compiler:

```sh
make -f tools/linux_atomic_bitops_v1.mk check-linux-atomic-bitops-v1-source
```

Build using an already qualified kernel-profile compiler:

```sh
make -f tools/linux_atomic_bitops_v1.mk build-linux-atomic-bitops-v1 \
  HIA_ATOMIC_BITOPS_COMPILER_DIR=/absolute/qualified/profiles/kernel \
  HIA_ATOMIC_BITOPS_BUILD_OUTPUT=/absolute/fresh/atomic-bitops/build
```

The builder reuses the complete original `bootstrap_hia_kernel.validate_compiler` admission. It preserves the validator, original lock, qualification report, compiler source, all three compiler generations and all three B images. It runs two empty-PATH compilations, requires identical ELF objects, checks the six locked-CAS sites and eight public exports, rejects undefined symbols, and links with `-Bsymbolic --no-undefined -z noexecstack`.

The builder never executes the result. Run the separate native comparison against a completed build:

```sh
make -f tools/linux_atomic_bitops_v1.mk native-linux-atomic-bitops-v1 \
  HIA_ATOMIC_BITOPS_BUILD_REPORT=/absolute/atomic-bitops/build/report.json \
  HIA_ATOMIC_BITOPS_LIBRARY=/absolute/atomic-bitops/build/linux-atomic-bitops.so \
  HIA_ATOMIC_BITOPS_NATIVE_OUTPUT=/absolute/fresh/atomic-bitops/native
```

The native target consumes the supplied build; it has no implicit rebuild prerequisite. `HIA_ATOMIC_BITOPS_QUALIFICATION_ROOT` selects a retained checkout containing the unchanged original validator when the component sources are staged separately. The standalone Make fragment does not alter the root production default.

## Recorded build

The first correct build passed with exactly two HIA compiler invocations and no native subject or guest calls.

| Artifact | Bytes | SHA-256 |
| --- | ---: | --- |
| HIA source | 5,501 | `49ed406637914a242d49d7c62ee88c7a3021686ec7470d12fc5d224c8ca888e9` |
| Qualified kernel compiler | 870,835 | `b19fe9a9388a8f1fee38dda4549a7728ec88265d6cc51a571737afeb7e190a78` |
| HIA object | 5,136 | `73b81fdd8b3572e7c6b97d545b0864727aac64e4bb8555a135ba7a33e0f4475e` |
| Native library | 17,376 | `7805ee2f2ddf5040653b9a456570af4d2384ce91bda722946f3c78316567618c` |
| Library text | 4,290 | `cfec29653223580a031bdee27744a1286e2e1f7a5e448488799c8f6ae35ec7e9` |
| Original build report | 14,479 | `97b899b0b832caef9ba166cf4efb86c16029eaca761c9421396e320bea902561` |

Two deliberately incorrect source variants were also compiled twice each: one ignores the word displacement and one reverses the old-bit result. Their identities and outputs are kept separate from the correct build. Compiling an error control is not itself behavioral detection; only the native comparison can establish that result.

Production allocator and scheduler consumers still require their own ownership, lifetime, composition and execution qualifications. Whole-Linux acceptance remains `HOLD`.

## Completed native qualification

After the ai395 H tunnel became unavailable, the unchanged selected-profile restorer verified 3,046 capsule members and restored the eight kernel qualification files locally. The original validator admitted the same compiler. The three sources were each compiled twice again: six additional HIA invocations, separately recorded from the earlier six ai395 invocations. The correct object, library and complete text exactly match the identities above. The earlier builds retain zero native credit.

| Measure | Correct HIA | Original Linux C |
| --- | ---: | ---: |
| Actual exported calls returned | 462,193 | 718,339 |
| Sequential comparisons | 7,392 | 7,392 |
| Fixed eight-thread campaign calls | 426,184 | 426,184 |
| Lock-pair calls including actual retries | 28,617 | 284,763 |
| Successful protected critical sections | 4,096 | 4,096 |

The standalone Make target ran the correct native campaign once. Its 2,688 sequential fixtures cover all 64 within-word positions plus 20 signed boundaries, eight exports and four patterns. Repeated operations compare returns, the complete accessible page and unaffected words/canaries with original C. Forty-eight eight-thread trials cover same-bit winners, clear transitions, flip parity, distinct bits, negative indices and separate words. Native pthreads call function pointers without Python callbacks.

Four lock-pair trials use indices 0, 63, -1 and 64. Each side completes 1,024 protected entries per trial, with counter 1,024, zero overlapping or remaining active entrants, no bounded-progress stop, and restored lock/neighbor contents. Scheduling-dependent retry counts are recorded independently. The counts above measure exported returns; internal wrapper calls are not added.

### Behavioral controls and assertion guards

Both wrong libraries reached actual calls before rejection. The no-word-offset control returned 5,633 HIA and 5,633 C calls before f0 at nr=64 produced different memory despite both returns being 0. The inverted-old-bit control returned one call per side before f0 at nr=0 returned 1 instead of 0. Including these rejected controls, the local operation records 467,827 HIA and 723,973 C returns, all with known counts. Only the correct campaign receives acceptance credit. The operation ran six HIA compilations, three C-reference compilations and zero guests.

The author, builder and native-test entries each rejected Python -O and -OO before creating output directories or starting compilation/native work. All six checks preserve the source and have zero additional compiler/native/guest credit. Their records form a separate supplement to the sealed native archive.

### Original evidence

Correct native report: 321,295 bytes, SHA-256 `0d9317e89c6a489d90895f999d83c367a9dfed8b4e35d459e7a09c1e4bef1f1a`. Complete local operation report: 517,324 bytes, SHA-256 `b687ef5076704e1c00ee0166a09417e460a90842e8fa2dcde138ae5b08544cbf`.

Sealed native archive: 344,616 bytes, SHA-256 `dc5adeec79f80908c75d5d0379234d0c81082d4231e49fec8d2f8adc87386514`. Its index is 93,256 bytes, SHA-256 `1711081cd843ca3ceb2e7c4f34bcbd9947d27559e7d53fa83b94cea43ae237cd`. Complete readback verified 306 members, 228 files and 30,459,676 original bytes. The archive retains all three builds, C/native streams, failure snapshots, exact sources and headers, and the preparation-only /usr/bin/time failure. That failure had zero compiler/native calls; the executed recorder used os.wait4 resource observations.

The source and native behavior are qualified for ordinary owned x86-64 RAM under the stated contract. Production allocator/scheduler adoption, SMP/interrupt integration, a general HIA/LKMM ordering proof and whole-Linux acceptance remain separate open obligations.

## Reproduced by GitHub Actions

[Run 52971067769](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/52971067769),
attempt 1 at source `12fe2ba03f829c0857a6f43698311984eb72a057`,
completed successfully. Job `164006904378` completed source freezing,
compiler restoration, the existing atomic64 and signed-helper checks, the
new bitops build/native/readback step, complete archiving and upload.

The bitops portion compiled HIA twice and the original C reference once.
Native execution records **453,080 HIA returns** and **455,481 C returns**:
2,688 sequential fixtures, 7,392 return comparisons, 48 eight-thread trials
and four lock-pair trials. Scheduling-dependent retries retain their own
observed counts. This is distinct from the local qualification above. CI ran
the correct library; source-error-control and optimization-refusal counts in
this campaign are zero. The earlier two rejected controls and six
optimization refusals retain their original local evidence.

The [complete capsule](../validation/linux-atomic-bitops-ci-52971067769-v1/README.md)
preserves artifact `18332409618`. Its original ZIP is 35,433,365 bytes,
SHA-256 `146a122b0b5a1dfc61fc9a9154eb449cd2f1ba5e69ef2c1be117419ede1576be`.
The tar/XZ is 33,263,456 bytes, SHA-256
`d1673d8be5b022b81a95d4326df3258d092739dbddd3612d8cce94dbd43cf024`;
its original index is 2,169,513 bytes, SHA-256
`561351d4aec9dae655405132669020bf78586c35682a3bf1927e36d47a6c6749`.

The [independent artifact audit](../validation/linux-atomic-bitops-ci-52971067769-v1/audit-v2-report.json)
read all 10,458 members, 236,291,180 payload bytes and 9,205 frozen source files
against their Git blob identities. It checked the four original bitops
Make/readback exit codes, complete build/library bindings, worker configuration
and observations, original C headers and unchanged sources. The
[original native report](../validation/linux-atomic-bitops-ci-52971067769-v1/bitops-native-report.json)
retains full-width data and worker counts.

The fixed capsule lists 71 files, including 34 contiguous ZIP parts. Its recorded
source-parts restoration recreated the exact ZIP and verified the complete
archive as data. Acquisition, audit and restoration ran no compiler, native
subject or guest. This CI increment executes no guests and makes no new
production-runtime adoption or whole-Linux qualification claim.
