# Linux x86-64 atomic64 core

The HIA component implements the 23 basic interfaces in pinned Linux `arch/x86/include/asm/atomic64_64.h`, complementing the conditional atomic64 helpers. Independent CI run 52979265949 now qualifies the correct component and detects both deliberately incorrect libraries, with the complete original artifact and independently checked raw records retained. The earlier local campaign remains a separate historical observation whose full archive was lost.

## Original reference and ABI

The reference is `gregkh/linux` commit
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. The complete original atomic64 and
compare-exchange headers, with their license notices, are retained under
`tests/linux_reference/atomic64_core_v1_locked/`. The reference reuses the
unchanged `rmwcc.h` and `linux/args.h` in
`tests/linux_reference/atomic_bitops_v1_locked/`. The ABI records all five
original SHA-256 identities.

The target is x86-64 LP64. Each argument and result occupies one 64-bit word.
A counter is one aligned eight-byte word at the original
`atomic64_t.counter` offset. Signed values use their two-complement bit
patterns. Boolean wrappers return exactly 0 or 1; void wrappers return 0.

| Export | Original Linux interface | Arguments | Result |
| --- | --- | --- | --- |
| f0 | arch_atomic64_read | slot | two-complement bit pattern of the observed old counter |
| f1 | arch_atomic64_set | slot, value | 0 adapting Linux void |
| f2 | arch_atomic64_add | value, slot | 0 adapting Linux void |
| f3 | arch_atomic64_sub | value, slot | 0 adapting Linux void |
| f4 | arch_atomic64_sub_and_test | value, slot | Linux bool normalized to exactly 0 or 1 |
| f5 | arch_atomic64_inc | slot | 0 adapting Linux void |
| f6 | arch_atomic64_dec | slot | 0 adapting Linux void |
| f7 | arch_atomic64_dec_and_test | slot | Linux bool normalized to exactly 0 or 1 |
| f8 | arch_atomic64_inc_and_test | slot | Linux bool normalized to exactly 0 or 1 |
| f9 | arch_atomic64_add_negative | value, slot | Linux bool normalized to exactly 0 or 1 |
| f10 | arch_atomic64_add_return | value, slot | two-complement bit pattern of the new counter |
| f11 | arch_atomic64_sub_return | value, slot | two-complement bit pattern of the new counter |
| f12 | arch_atomic64_fetch_add | value, slot | two-complement bit pattern of the observed old counter |
| f13 | arch_atomic64_fetch_sub | value, slot | two-complement bit pattern of the observed old counter |
| f14 | arch_atomic64_cmpxchg | slot, expected, replacement | two-complement bit pattern of the observed old counter |
| f15 | arch_atomic64_try_cmpxchg | slot, expected_slot, replacement | Linux bool normalized to exactly 0 or 1 |
| f16 | arch_atomic64_xchg | slot, replacement | two-complement bit pattern of the observed old counter |
| f17 | arch_atomic64_and | value, slot | 0 adapting Linux void |
| f18 | arch_atomic64_fetch_and | value, slot | two-complement bit pattern of the observed old counter |
| f19 | arch_atomic64_or | value, slot | 0 adapting Linux void |
| f20 | arch_atomic64_fetch_or | value, slot | two-complement bit pattern of the observed old counter |
| f21 | arch_atomic64_xor | value, slot | 0 adapting Linux void |
| f22 | arch_atomic64_fetch_xor | value, slot | two-complement bit pattern of the observed old counter |

All addressed words are live, aligned, owned, writable coherent RAM.
Read also requires writable memory because its implementation uses a
non-changing locked CAS. The `try_cmpxchg` expected-value word is private,
exclusively owned and disjoint from the counter and concurrent accesses.
Allocation lifetime and reclamation are caller obligations. Zero retains
its original value, Boolean or adapted-void meaning; it is not an
invalid-pointer error code. The complete contract is in
`compatibility/linux-atomic64-core-v1-abi.json`.

## Atomic transition argument

Each fetch-update loop computes a new value from the current observed
counter. A successful locked CAS is its linearization point and returns the
word replaced at that instant. A failure supplies the actual observed word
for the next attempt, which recomputes the new value. A value changing away
and back does not invalidate this value-based operation: the successful
transition still acts on its actual old counter.

This argument covers fetch-add and the three fetch-bitwise operations.
Subtract adds the wrapping negation. All arithmetic is modulo `2^64`,
including negation of `INT64_MIN`. Add-return and sub-return derive the new
value from their successful update's old value. Zero tests compare that new
value with zero; add-negative tests its high bit. These Boolean results
describe the operation's own transition even if a later thread changes
the counter before the result returns.

The single-CAS compare-exchange returns the actual old word. Try-CAS compares
that word with the private expected value: success returns one and preserves
the expected value; failure writes the observed word to expected and returns
zero. Its expected-slot read is itself a non-changing locked CAS, so success
preserves the value without promising an absence of write transactions.

Exchange retries until it replaces the observed word and returns that word.
Set discards the exchange result. Void arithmetic and bitwise wrappers
similarly discard their fetch result.

Locked CAS supplies stronger x86 ordering than the reference's plain
read/set. Retry loops have no fixed bound under contention; equivalence to
every original operation's single-instruction progress bound or performance
is not asserted. General HIA/LKMM semantics, other architectures, IRQ/NMI use,
production consumers and whole-Linux concurrency remain separate obligations.

## Qualified compilation

The builder uses the unchanged original
`bootstrap_hia_kernel.validate_compiler`. It retains the validator, lock,
qualification report and seven qualification artifacts. It runs the compiler
twice with an empty PATH, then checks identical complete objects, no undefined
symbols, 23 exact public exports and 12 locked CAS sites. Linking requires no
undefined symbols and a non-executable stack. Sources, compiler artifacts and
build-tool identities are checked again before reporting PASS.

The compiler was restored into a new r2 directory after the earlier temporary
directory became unavailable. The original restorer verified 3,046 members
and 63,326,424 raw bytes, then restored eight profile files. This data restore
ran no compiler, native subject or guest.

| Correct-build artifact | Bytes | SHA-256 |
| --- | ---: | --- |
| HIA source | 8,114 | b0d728425c01242dc3af302d23c0a41849524a6de08693c71a54dad413b475cf |
| Qualified compiler | 870,835 | b19fe9a9388a8f1fee38dda4549a7728ec88265d6cc51a571737afeb7e190a78 |
| Complete object | 8,136 | ff59d0d8c44183df34673f1dde208671b0b00a8766f1d005c6f870882939a4d8 |
| Shared library | 17,800 | 5ef71ada782f0eb1c18dcaf32337a0a32714dd64e59fe26914cfc695ebdd5419 |
| Complete library text | 6,877 | d115b71a4c3f04d10d8ecd2ea6e6473684d70086bc93ab867050cfedd047d52c |
| Build report | 16,638 | 15f8d28a51f12638bac61d128f32bd5258be3fb13d2be27634ab3af567eb278c |

Two incorrect sources were also compiled twice each: one returns the new
value from fetch-add, and the other drops try-CAS's failed expected-value
writeback. The six compiler invocations establish their actual objects;
that build checkpoint recorded no behavioral execution. The operation retains four
original zero-exit commands: source check, correct build and two control
builds. No C oracle was compiled in this checkpoint.

From a checkout with the qualified kernel profile available, reproduce the
source and correct component as follows. Output must be outside the checkout
and must not already exist.

```sh
python3 -I -S -B tools/author_linux_atomic64_core_v1.py --check
python3 -I -S -B tools/build_linux_atomic64_core_v1.py \
  --compiler-dir /absolute/path/to/qualified/kernel \
  --qualification-root /absolute/path/to/qualification-checkout \
  --output /absolute/path/outside-checkout/atomic64-core-build
```

The compiled-build records in `validation/linux-atomic64-core-build-v1/`
preserve original commands, streams and identities independently from the
subsequent native campaign. The Make file used by those recorded commands is
retained in that evidence directory. The standalone `tools/linux_atomic64_core_v1.mk` now provides source, build and
native targets; the native target consumes an existing build and never
implicitly recompiles the HIA subject.

## Native consumer and observed local execution

The native consumer adapts all 23 unchanged Linux C interfaces through owned aligned RAM. Its sequential matrix has 8,146 cases; concurrent checks cover 26 paired eight-pthread trials and 64 paired two-pthread set/RMW races. Complete before/after maps, scalar returns, private compare-exchange expected values and per-thread returned values are retained by the driver. Shared-library bytes are sealed in memfds and actual loaded text is checked before and after execution. An independent data reader recounts persisted records without calling either library.

The [local observation handoff](../validation/linux-atomic64-core-native-local-observation-v1-20261231/README.md) preserves the final driver, exact two-line host UAPI fix and hash-matched surviving streams. The terminal output reported 61,384 HIA and 60,200 original C returns for the correct source; the fetch-add control was rejected after 1/1 returns and the try-CAS control after 2/2. The r1 environment compile failure preceded all library calls. Native-stage C compiler attempts totaled four, including that failure; this stage added zero HIA compiler or guest executions. Eight optimization entry checks were observed, including two checks after the small environment fix.

The environment reset removed the original native reports, complete case streams, thread arrays and loaded-text evidence before their full archive was durably copied. The complete local archive gate remains `HOLD`; the surviving terminal stream is not a substitute for those records. The independent CI campaign below supplies its own complete evidence and actual call counts. The frozen 8,135-byte ABI retains its original compilation metadata.

The two exact control sources are available under `tests/linux_atomic64_core_v1/controls/`. Their source hashes match the earlier compiled-build archive. A negative control passes only when the native driver records the intended functional mismatch, positive actual return counts, complete data readback and final input custody. An arbitrary nonzero exit cannot pass a control. A failed native recipe returns Make exit 2 while preserving its original FAIL report.

## Independent CI native qualification

[Run 52979265949](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/52979265949) completed at source commit `720d6eb289ea849cfc81662872a4f38808deb84d`. The current [component qualification](../compatibility/linux-atomic64-core-v1-native-qualification.json) binds this independent result.

| Source | Actual HIA returns | Original C returns | Result |
| --- | ---: | ---: | --- |
| Correct | 65,402 | 61,038 | PASS |
| Fetch-add returns new | 1 | 1 | Exact wrong old-value return detected |
| Try-CAS drops expected update | 2 | 2 | Exact missing expected-slot update detected |
| Entire campaign | 65,405 | 61,041 | Correct source and two rejected controls |

The correct source completed 8,146 sequential cases, 26 paired eight-pthread trials and 64 paired two-pthread set/RMW races. This CI campaign performed six HIA compilations and three C compilations. All six optimized-Python entry checks refused with the exact expected stderr before output creation. Both incorrect native reports remain FAIL; independent readers identify their precise functional counterexamples. Return totals count public calls after they return, and omit unobserved internal CAS retries.

The [complete CI capsule](../validation/linux-atomic64-core-ci-52979265949-v1/README.md) contains the original 38,925,861-byte ZIP in 38 parts. SHA-256: `7e1d34ad2966195a4956a9a7fecb66b41e3adc877a801804fae9971b16aca692`. All 11,216 archive members, 297,457,455 regular-file payload bytes and 9,272 frozen source identities passed byte/mode readback. The portable reader reuses the original return decoder with an explicit archive-path mapping and reproduces all three original results. Its 153 listed capsule files include the 38 ZIP parts. An actual complete restoration also passed.

An additional [whole-page check](../validation/linux-atomic64-core-ci-52979265949-v1/root-failure-page-readback/report.json) independently reconstructs each negative control's full 4,096-byte initial page. Fetch-add changes only the counter's eight bytes in both implementations. The dropped-expected control leaves its entire subject page unchanged while the original C changes only the expected slot. Every other byte matches. This checks the precise complete memory effect, beyond matching the saved page hashes.

These preservation, restoration and whole-page checks execute no compiler, native component or guest. Reproduce the portable data check from the capsule directory with `python3 -I -S -B restore_capsule.py --capsule-dir . --output /absolute/fresh/path`. The earlier lost local archive remains recorded as unavailable and supplies no evidence to this CI qualification. Production-kernel adoption and general HIA/LKMM equivalence remain open.

## Observer failure handling repair

The transport now terminates with `_Exit(126)` on a failed `pthread_join`, before destroying shared synchronization objects or returning through storage that a live worker may still reference. The Python parent marks subject/reference totals unknown (`null`) once the worker process starts. Only an observed terminal record supplies known totals; a partial record retains completed returns separately. A failed process launch keeps the known zero count.

The [complete failure-path packet](../validation/linux-atomic64-core-observer-failure-v1/README.md) includes the exact original and fixed drivers, five original Linux headers, two harness builds, all commands and streams, Python state snapshots, and the unsuccessful first harness compilation. Each actual harness starts eight pthreads in an independent nonreturning stub and injects a join error. The original transport returned while those threads were live; the corrected transport exited at the first failed join. Three actual stdlib child executions check missing terminal records; three separately labelled synthetic metadata cases check terminal-count propagation.

Across both preparation attempts there were three observer C compilation attempts, two observer executions and three stdlib child executions. HIA compiler calls, HIA calls, Linux oracle calls and guests were all zero. The original successful functional CI capsule above remains the record for its frozen source revision. This change repairs observation of failure and preserves the functional matrix and successful join path.
