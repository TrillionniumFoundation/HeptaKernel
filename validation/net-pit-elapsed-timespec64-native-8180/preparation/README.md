# Standalone C unit preparation: PIT elapsed lower-bound adapter

Status: **source and recipe prepared; no C compilation, link, fixture, provider or guest execution at this stage**. ROOT's new HIA compilation and the provider's previous finite native qualification remain separate evidence.

The fixture is `tests/net_pit_elapsed_lower_timespec64_unit.c`, blob6c1f8604cd8b2c78f785385e4acc1f8f4f8bfeec,14291bytes. It has one direct ordinary C call site:

```c
extern uint32_t native_pit_epoch_elapsed_lower_timespec64(
    uint8_t *output, uint64_t output_len,
    uint64_t first, uint64_t last, uint64_t quota);
```

The required target is C11, Linux x86-64 LP64, little-endian. Signed/unsigned128 are explicit GCC-compatible extensions. Static assertions fix pointer/size_t/u64 width64, u32 width32 and byte width8.

## Object and ABI binding

A read-only Node pass whole-read and reread seven fixed inputs totaling37390bytes. It checked whole object identities, both complete672-byte ABI contributions, GLOBAL FUNC symbols, text identities and the component's sole relocation. No code in those objects was executed.

- Component:3056B, e75bdda9de06b0757b94945324afdb736cdac9fd; export[7,1,1,1], result3(u32), effects12(write,trap), contract1.
- Provider:3968B, e34be1f63e9d662bcd92c354c760db0689ce061f; timespec export[7,1], result3, effects12, contract1.
- Component import: native_linux_ns_to_timespec64[7,1], matching result/effects/contract, one recorded external call.
- The C argument words agree with RDI=pointer, RSI=length, RDX=first, RCX=last, R8=quota. The fixture checks the logical u32 result; it does not claim full machine RAX.
- Component export span is1449+91 in its1540-byte text. The sole PLT32 patch is at1333, symbol3, addend-4. Provider text is2476bytes.

The original new compilation report is [db59997f607d96530bd9228a3cf5c00d130114f6](https://github.com/TrillionniumFoundation/HeptaKernel/blob/bdce034ac6db7cf8955f7321796acfd015ed0067/validation/net-pit-elapsed-timespec64-compile-8180/actual-01/report.json). Its exact candidate.o.base64.txt is retained beside it. Provider provenance is [3e2cbac17238defde49c0ba6d88a838451579d7a](https://github.com/TrillionniumFoundation/HeptaKernel/blob/bdce034ac6db7cf8955f7321796acfd015ed0067/validation/linux-ns-time-pair-native-8180/actual-01/actual-result.json).

See abi-readback.json and read-abi-inputs.mjs for the complete byte-only observation and method. This confirms identities and ABI agreement, not execution semantics.

## Oracle, buffers and finite coverage

The independent oracle checks len<16 first, expecting2 without writes. Otherwise it admits only1<=quota<=512 and first<=last<quota, expecting1 without writes on refusal. All u64 inputs fit signed128; subtraction happens only after admission. It then uses unsigned128 quotient/remainder:

```text
cycles = max(0,last-first-1) * 58976
seconds = cycles / 1193182
nanoseconds = ((cycles % 1193182) * 1000000000) / 1193182
```

This divides cycles into whole seconds first, independently of the HIA total-nanoseconds/provider pipeline. Sixteen literal oracle checks precede any target call, covering zero/one-window behavior, a credited window, second crossings, the maximum pair, quota refusal, rollback and short precedence.

Every call uses a freshly patterned135-byte _Alignas(16) backing array. Output starts at32+skew for skews0,1,7. Lengths are0..15,16,17,31,64. Every view is fully backed with at least32 bytes on either side; len0 still receives a real in-array pointer. The expected allocation begins as a full copy; only valid sufficient views replace its first16 output bytes.

The return and all135 backing bytes are compared, including canaries, unused capacity and refused-call contents. A mismatch prints the complete actual/expected135-byte arrays and tuple/context, then stops before any further target call. No invalid pointer, loader, gate or privileged operation is used.

| Group | Vectors | Calls | Short | Success | Invalid |
| --- | ---: | ---: | ---: | ---: | ---: |
| All delta translations | 2048 | 122880 | 98304 | 24576 | 0 |
| All quota edges | 2048 | 122880 | 98304 | 12288 | 12288 |
| Boundary/sentinel | 50 | 3000 | 2400 | 204 | 396 |
| Fixed-seed full width | 256 | 15360 | 12288 | 0 | 3072 |
| Total | 4402 | 264120 | 211296 | 37068 | 15756 |

Expected whole backing comparison:35656200bytes. These are prospective counts, derived by exact BigInt enumeration and source-loop arithmetic; they are not native observations. Each vector has20 lengths times3 alignments. Per-group and total budgets stop excess calls, and final counts must match before success output.

All delta0..511 values get four placements. All quota1..512 values get repeated/end-point reads, last==quota and rollback. Boundary words include0/1/2/510/511/512/513, sign bit, busy18446744073709551600 and UINT64_MAX. Fixed SplitMix64 consumes first,last,quota in explicit statement order. vector-inventory.json fixes the sequence and expected counts. It does not exhaust all u64 triples, all ordered pairs or all addresses. Nested provider calls are not instrumented.

## Expected later execution

expected-recipe.json binds the exact fixture and both existing objects. It proposes one GCC14 C11/O2/warnings/pedantic compile-link driver, no PIE and non-executable stack, then one20-second ordinary unit process capped at264120 target calls. The compiler identity comes from the provider's original report; ROOT must whole-read the current tool before using it. This stage did not invoke GCC.

No HIA source or provider is rebuilt. The recipe is data and creates no workflow or activation. Before admitting a later run, ROOT observes actual linked placement: full1540-byte component text may change only in its sole4-byte import displacement, which must target the provider timespec export; all2476 provider text bytes and both672-byte metadata contributions must remain identifiable.

Retain exact inputs/compiler, command/environment, full compile/unit streams and terminals, complete executable, linked-byte review and post-run whole readback. A PASS prefix or saved JSON alone is insufficient.

The composition has not run. The provider's prior312840-call qualification and ROOT's two HIA builds do not supply that missing result. Real clock samples still require the same uninterrupted active generation/quota; numeric admission cannot prove provenance. No existing TCP/clock/IRQ caller, time syscall or kernel image is changed.

The135-byte layout and20-length/3-skew matrix follow the prior GPL-2.0-only ns-time ordinary fixture f9c53de67352dc1f6d81c7c006ed740656727ac7. This target, oracle, vector sequence, counts and object binding are new. The stopped ordinary32 owner/loading/guest paths remain stopped.
