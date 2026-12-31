# Linux x86-64 atomic32 core

The HIA source implements the 23 architecture atomic interfaces in pinned Linux `arch/x86/include/asm/atomic.h`, using the independent `hepta.hia.program.kcas32.v1` profile. The completed local native campaign passes the original-Linux-C comparison for the stated owned-memory cases and detects both intentionally incorrect sources. The existing kernel compiler lock and production runtime remain unchanged.

## Completed local native qualification

The local campaign used the exact frozen source, builder, reference transport and native driver. It completed all 13 component commands, including expected refusals and failing controls, and its outer entry returned exit 0. The correct implementation returned **64,547 HIA calls and 61,423 original Linux C calls**, covering 8,146 sequential cases, 26 eight-thread trials and 64 two-thread mixed set/RMW trials. External CAS retry loops produce independent HIA and C call totals; those totals count actual returned calls.

Both behavioral controls were detected. The fetch-add-returning-new source failed after one returned call per implementation. The try-CAS source that omits the expected-slot update failed after two returned calls per implementation. Their original reports retain FAIL; the separate independent reader records CONTROL_REJECTED_PASS and verifies the complete original failure pages. Including controls, actual return totals are 64,550 HIA and 61,426 C.

This campaign performed 6 HIA compiles, 3 C compiles and 6 optimization-mode refusals. It reused the previously qualified CAS32 provider through pure read-only admission, with zero new provider bootstrap/qualification campaigns and zero guest executions.

The [complete evidence capsule](../validation/linux-atomic32-core-local-native-r1-20261231/README.md) retains all original reports, raw return streams, pages, frozen inputs, provider copies, compiled objects and libraries. Six ordered parts reconstruct the 5,812,904-byte archive; its complete index covers 12,908 files and 675 directories, with every byte and mode checked. The portable data reader verifies the archive without executing retained programs. This result establishes the finite x86-64 component campaign; kernel integration and full Linux acceptance remain pending.

## Memory and wire representation

`atomic_t.counter` occupies exactly four bytes with four-byte alignment. The component uses true `x86.atomic.cmpxchg32` accesses; it does not widen a four-byte Linux object to an eight-byte CAS target. Pointer arguments are 64-bit addresses. Scalar input words contribute only their low 32 bits. Integer results preserve the original signed-int bit pattern in the low 32 bits and zero extend it in the HIA u64 wire result. This lossless wire representation is distinct from a C int-to-uint64_t sign extension. Boolean results are exactly 0/1, and void wrappers return 0.

Each object must remain live, owned and writable for the whole operation. The try-CAS expected pointer is a separate private four-byte word. A failed comparison stores the actual observed old32 value there; success leaves its value unchanged. The caller contract and all signatures are frozen in [linux-atomic32-core-v1-abi.json](../compatibility/linux-atomic32-core-v1-abi.json).

## Interfaces

| Export | Original Linux interface | Argument order |
| --- | --- | --- |
| `f0` | `arch_atomic_read` | `slot:u64` |
| `f1` | `arch_atomic_set` | `slot:u64`, `value:u64` |
| `f2` | `arch_atomic_add` | `value:u64`, `slot:u64` |
| `f3` | `arch_atomic_sub` | `value:u64`, `slot:u64` |
| `f4` | `arch_atomic_sub_and_test` | `value:u64`, `slot:u64` |
| `f5` | `arch_atomic_inc` | `slot:u64` |
| `f6` | `arch_atomic_dec` | `slot:u64` |
| `f7` | `arch_atomic_dec_and_test` | `slot:u64` |
| `f8` | `arch_atomic_inc_and_test` | `slot:u64` |
| `f9` | `arch_atomic_add_negative` | `value:u64`, `slot:u64` |
| `f10` | `arch_atomic_add_return` | `value:u64`, `slot:u64` |
| `f11` | `arch_atomic_sub_return` | `value:u64`, `slot:u64` |
| `f12` | `arch_atomic_fetch_add` | `value:u64`, `slot:u64` |
| `f13` | `arch_atomic_fetch_sub` | `value:u64`, `slot:u64` |
| `f14` | `arch_atomic_cmpxchg` | `slot:u64`, `expected:u64`, `replacement:u64` |
| `f15` | `arch_atomic_try_cmpxchg` | `slot:u64`, `expected_slot:u64`, `replacement:u64` |
| `f16` | `arch_atomic_xchg` | `slot:u64`, `replacement:u64` |
| `f17` | `arch_atomic_and` | `value:u64`, `slot:u64` |
| `f18` | `arch_atomic_fetch_and` | `value:u64`, `slot:u64` |
| `f19` | `arch_atomic_or` | `value:u64`, `slot:u64` |
| `f20` | `arch_atomic_fetch_or` | `value:u64`, `slot:u64` |
| `f21` | `arch_atomic_xor` | `value:u64`, `slot:u64` |
| `f22` | `arch_atomic_fetch_xor` | `value:u64`, `slot:u64` |

## Transition semantics

All updates use 32-bit locked CAS. Each failed retry receives an explicitly zero-extended observed old value, so the next comparison has a canonical expected word. Fetch operations return the successfully replaced old32 value. Arithmetic return wrappers mask their sum or difference with `0xffffffff`; negative-result testing uses bit 31 after that narrowing. Negating a subtraction operand in u64 and retaining its low 32 bits implements the same modulo-2^32 subtraction. Bitwise operations retain all original adjacent bytes because their memory update is four bytes wide.

The source has 12 CAS32 sites and 23 public exports. Its direct read uses a non-changing CAS, requiring writable coherent RAM. The x86 locked operations provide stronger ordering than some original relaxed accesses; a general HIA/LKMM or all-architecture ordering result is a separate obligation.

## Original reference and source check

The complete 4,514-byte `atomic.h` at Linux commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d` is retained with its license notice under `tests/linux_reference/atomic32_core_v1_locked/`. Its SHA-256 is `1ba1e1ef1403c9be2f00494c1ba22cff87044d442ef90a5da18a863877e88b18`. Its existing compare-exchange, condition-code and atomic64 include dependencies remain the unchanged references already retained by the atomic64 core and bitops lanes; their identities are listed in the ABI.

```sh
python3 -I -S -B tools/author_linux_atomic32_core_v1.py --check
```

That actual command returned `linux-atomic32-core-source-bytes=8297` with exit 0. The [source receipt](../validation/linux-atomic32-core-source-v1/source-check-observation.json) binds the exact source and author bytes. It records zero HIA compiler invocations, C compilations, native subject calls and guests.

The original source checkpoint preceded the separate CAS32 compiler qualification and component differential campaign. Those later results are now retained in the completed local qualification above. The original source-only receipt remains historical evidence; full Linux acceptance remains `HOLD`.

## CAS32 build consumer

The source builder `tools/build_linux_atomic32_core_v1.py` requires a PASS admission from `qualify_hia_kernel_cas32_v1.validate_compiler(directory)` with profile `hepta.hia.program.kcas32.v1`. It retains the entire provider directory, its qualification report and evidence index. Pure validation must return exactly the same admission for the original and retained directories before compilation and at final readback.

The builder compiles the source twice with an empty PATH and requires identical ELF objects and empty compiler stderr. Disassembly must contain exactly 12 locked DWORD compare-exchanges, each followed by `mov eax,eax` zero extension. Linking requires exactly exports `f0` through `f22`, no unresolved symbols and a non-executable stack. All original and retained input bytes are rechecked before PASS.

```sh
python3 -I -S -B tools/build_linux_atomic32_core_v1.py \
  --compiler-dir /absolute/path/to/qualified/cas32-provider \
  --qualification-root /absolute/path/to/HeptaKernel \
  --output /absolute/fresh/path/atomic32-core-build
```

The final builder passed Python parsing. The unchanged early `-O` and `-OO` refusal guard was exercised on its reviewed draft before a custody-only correction added final checking of retained copies. [Source evidence](../validation/linux-atomic32-core-builder-source-v1/source-review.json) binds both versions and the exact correction. The source check performed zero HIA/C compilations, library calls, provider admissions or guest executions. The subsequent CAS32 qualification and successful component build/native campaign are recorded above.

## Original-Linux-C native comparison harness

`tests/test_linux_atomic32_core_v1.py` and `tests/linux_atomic32_core_native_transport_v1.c` provide a separate native campaign for these 23 interfaces. The driver consumes an already built library and build report; the native Make target does not implicitly compile HIA. Both parent and worker require pure admission of the complete CAS32 provider, including its frozen validator, reader, qualification and evidence inventory.

The planned campaign contains 8,146 sequential cases, 26 eight-thread cases and 64 paired two-thread races. Scalar fixtures include tagged upper halves, 32-bit wraparound and sign-bit boundaries. Counter slots alternate between offsets 64 and 68 to exercise valid four-byte addresses with both eight-byte alignment classes. The expected word is private, four bytes wide and separate from the target. Full-page snapshots retain adjacent-byte canaries. The reference uses the pinned original Linux `atomic.h` with its unchanged compare-exchange and condition-code dependencies.

Two retained source controls deliberately return the new value from fetch-add and drop the expected-value update on failed try-CAS. Their original failing reports must remain failures; an independent reader may recognize the intended failure without converting the source result into a pass.

If `pthread_join` fails, the transport exits immediately with code 126 before releasing shared stack owners. Worker return totals start unknown and become known only when actual terminal records support them. A crashed or incomplete worker therefore contributes no fabricated zero count.

```sh
make -f tools/linux_atomic32_core_v1.mk native-linux-atomic32-core-v1 \
  HIA_ATOMIC32_CORE_COMPILER_DIR=/absolute/path/to/qualified/cas32-provider \
  HIA_ATOMIC32_CORE_BUILD_REPORT=/absolute/path/atomic32-core-build/report.json \
  HIA_ATOMIC32_CORE_LIBRARY=/absolute/path/atomic32-core-build/linux-atomic32-core.so \
  HIA_ATOMIC32_CORE_NATIVE_OUTPUT=/absolute/fresh/path/atomic32-core-native
```

The [native harness source manifest](../validation/linux-atomic32-core-native-source-v1-20261231/publication-manifest.json) retains the exact sources, source parse and pure case-generation result, two optimization-refusal observations, a Make dry run and the join correction. These actual checks performed zero HIA compilations, C compilations, provider admissions, native subject calls and guest executions. That source manifest describes the prepared campaign; the completed local native result and full retained evidence are recorded above.
