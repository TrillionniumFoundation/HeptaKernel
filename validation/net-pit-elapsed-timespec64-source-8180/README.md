# Conservative PIT-epoch elapsed lower-bound timespec64

This packet adds `src/net_pit_elapsed_timespec64.hepta.in`, exporting **native_pit_epoch_elapsed_lower_timespec64**. It implements an arithmetic bridge from two successful active PIT epoch observations to a normalized elapsed-time lower bound. Existing TCP, clock, IRQ and syscall callers are unchanged.

The source is 2,414 bytes, Git blob `1a98880b51f4113e8b719c85857a0e7aba2820b9`, SHA256 `30872d2d6158f85f92399c9ec2b3870431da1af423f14d20e279318c1523cecb`. It has one typed import, one exported function, eight blocks and one call site. It has no loop, hardware access or nanosecond clock-read operation.

**New-module status: source plus pure integer/buffer-model evidence.** This packet does not compile, link or execute the new HIA source. The existing time-pair provider has separate finite native evidence; that evidence is not inherited by this new caller.

## Exact interface and precedence

```text
native_pit_epoch_elapsed_lower_timespec64(
    output:mutbuf, first:u64, last:u64, quota:u64
) -> u32 effects(write,trap)

import native_linux_ns_to_timespec64(mutbuf,u64)
    -> u32 effects(write,trap)
```

The mutable view becomes pointer and length in the expected x86-64 LP64 System V ABI. The logical export therefore uses five register words: RDI output, RSI output length, RDX first, RCX last and R8 quota. These are source ABI expectations, not observations of this module's machine code. `abi.json` records the complete contract.

| Priority | Condition | Result and writes |
| --- | --- | --- |
| 1 | output length <16 | Return2; no writes, difference, multiplication, division or provider call |
| 2 | not(1<=quota<=512 and first<=last<quota) | Return1; no writes or elapsed arithmetic; no provider call |
| 3 | admitted difference d=last-first is0 or1 | Invoke the provider once with0ns |
| 4 | admitted difference d>=2 | Compute the exact expression below, invoke the provider once, return its status unchanged |

The two refusal codes are adapter statuses, not Linux errnos. On an admitted input, the frozen provider returns0 and writes little-endian signed seconds at offsets0..7 and normalized nanoseconds at offsets8..15. All remaining output capacity is unchanged. This follows the imported provider's contract; the new module itself performs no buffer store.

## Formula and complete unsigned-range proof

For admitted inputs:

```text
d = last-first
credited_windows = 0                  if d<=1
                   d-1                if d>=2
credited_cycles  = credited_windows * 58976
lower_ns         = floor(credited_cycles * 1000000000 / 1193182)
```

The source evaluates no difference until admission succeeds. It evaluates d-1 only after d>=2. This order matters for rollback and full-width sentinel inputs.

Since 1<=quota<=512 and first<=last<quota, both epoch values are at most511 and 0<=d<=511. The credited window count is at most510. Every intermediate is therefore bounded as follows:

| Intermediate | Maximum |
| --- | ---: |
| difference | 511 |
| credited windows | 510 |
| credited cycles | 30077760 |
| nanosecond numerator | 30077760000000000 |
| lower nanoseconds | 25208023587 |
| resulting seconds / nanoseconds | 25 / 208023587 |

The numerator is strictly less than2^55, hence every unsigned multiplication and subtraction on this admitted path agrees with ordinary mathematical arithmetic despite using wrapping HIA operations. The divisor1193182 is a positive constant. The final value is nonnegative and far below INT64_MAX, so its u64 representation is also the correct signed-nanosecond input for the imported provider.

The provider receives exactly one call on every admitted path, including d=0 and d=1. Refusal paths return directly. There is one shared convert block and no back edge.

The independent rational identity used by the data oracle is:

```text
C = credited_cycles
seconds = floor(C / 1193182)
nsec = floor((C mod 1193182) * 1000000000 / 1193182)
lower_ns = seconds * 1000000000 + nsec
```

This decomposition equals floor(C*1000000000/1193182). Because conversion floors a fractional nanosecond, it cannot increase the elapsed lower bound.

## Clock contract and limits

Constants and read semantics were bound to HeptaKernel snapshot `e0e75b5f9fc88ea1f99288e4540a3e98a42180bd` in the prior targeted audit `validation/time-consumer-audit-8180/READY.json`, blob `2d2d92c7cadc817173a4eecdfced6eeaacd9c3af`.

- [The fixed clock source](https://github.com/TrillionniumFoundation/HeptaKernel/blob/e0e75b5f9fc88ea1f99288e4540a3e98a42180bd/src/net_e1000_pit_clock.hepta) admits quota1..512, and phase2 requires epoch<quota. clock_arm admits remaining count58976..60000.
- [The project clock contract](https://github.com/TrillionniumFoundation/HeptaKernel/blob/e0e75b5f9fc88ea1f99288e4540a3e98a42180bd/docs/net-pit-clock-native.md) explains why the first partly elapsed window supplies no guaranteed elapsed-time credit.
- [The frozen TCP oracle](https://github.com/TrillionniumFoundation/HeptaKernel/blob/e0e75b5f9fc88ea1f99288e4540a3e98a42180bd/tests/net_tcp6_retransmit_support.py) binds PIT_HZ1193182 and WINDOW_MIN58976.
- Nanoseconds per second1000000000 is the unit used by the [frozen provider source](https://github.com/TrillionniumFoundation/HeptaKernel/blob/e0e75b5f9fc88ea1f99288e4540a3e98a42180bd/src/linux_ns_time_pair.hepta.in).

Successful f13 reads can reach511 under quota512. On the quota-th interrupt the clock enters phase3 and stores the terminal quota count; f13 then refuses. f14 returns stop status1 or0, not an epoch. This module therefore rejects last==quota, including the stopped count512.

**The scalar tuple cannot prove provenance.** A caller must establish two successful active f13 reads from the same uninterrupted clock generation and quota. Numerically plausible stop statuses or observations from different clock instances remain invalid inputs to this API even if the integer checks alone cannot distinguish them.

The elapsed bound omits interrupt-service and paused time. It has no corresponding finite upper bound on elapsed real time. The frequency is tied to the pinned emulated PIT profile; arbitrary hardware calibration is outside this work. This is not a clock_gettime, gettimeofday or getitimer implementation, a wall-clock timestamp, a post-quota liveness change, or actual kernel caller adoption.

The existing TCP helper remains unchanged: it compares epoch differences against conservative second-to-epoch thresholds and supports a wider nonwrapping model domain. No existing buffer is borrowed for the new output.

## Pure integer and complete-buffer model

`tools/check_net_pit_elapsed_timespec64_model.cjs` is a small handwritten projection, **not a HIA parser or interpreter**. It pins and reads the complete new HIA source, provider source, clock source and TCP oracle before and after the run. It also rereads its own whole bytes and the saved result. The pinned HIA and Python source text are never evaluated, imported or executed.

The projection follows the new guard/arithmetic/call structure using BigInt and explicit u64 wrapping. The provider is modeled only over the nonnegative reachable range, using quotient/remainder and a byte loop. The independent oracle first decomposes cycles into seconds and a fractional-cycle remainder, then floors fractional nanoseconds and encodes via DataView. Each case compares the complete allocation, including at least32 prefix and suffix bytes, the entire output view and extra capacity. All large constants and full-width scalar inputs are BigInt; only bounded byte values, buffer sizes and indices use Number.

One public-driver run completed with exit0 and empty stderr:

| Observation | Count |
| --- | ---: |
| Total model cases | 159610 |
| Successful outputs / modeled provider calls | 138103 |
| Invalid admitted-length tuples | 4837 |
| Short no-write outputs | 16670 |
| Whole allocation bytes compared | 17044286 |
| Modeled written bytes | 2209648 |
| Every ordered active pair at quota512 | 131328 |
| Every delta0..511 at every listed view length | 11776 |
| All512 quota boundary profiles | 14332 |
| Boundary and sentinel combinations | 1150 |
| Fixed-seed full-width tuple cases | 1024 |

All16 short lengths are exercised. Successful lengths are16,17,24,31,32,63,79. Boundary cases include quota0/1/512/513, last==quota, first>last, repeated reads, busy18446744073709551600, UINT64_MAX and sign-bit-set words. For every rejected input the projection also records zero elapsed arithmetic and zero modeled provider calls.

The transcript's 25,982,446 bytes were hashed incrementally rather than saved as a large artifact. SHA256 is `8af67c9d4f29e7970c5cda1e55ebd7dec403bf3fec8f793f06a49ae41a0f222e`; the report documents its56-byte header and allocation framing. The run used Node24.24.0 / V8 13.6.233.17-node.66 and recorded1,926ms. The model has200000-case,160-byte-per-allocation and30000ms cooperative bounds; the invoked Node heap limit was256MiB.

This dynamically covers all ordered pairs under the maximum quota and all quota boundaries, not every quota/pair triple or every invalid u64 tuple. The range proof and source review supply the general arithmetic argument. A projection pass does not verify parsing or compiler lowering of HIA.

### Reproduce the same public model

From a repository containing the fixed four inputs, choose a fresh output directory:

```sh
env -u NODE_OPTIONS -u NODE_PATH node --no-addons --max-old-space-size=256 \
  tools/check_net_pit_elapsed_timespec64_model.cjs . /tmp/hepta-pit-lower-new
```

Require exit0, empty stderr and the complete saved report. The report alone is not a process terminal receipt. `model-execution.json`, `model.stdout.json` and `model.stderr.txt` preserve the original run separately from `model-result.json`. There was one author model run; no compiler, linker, HIA, native, guest or project-Python invocation occurred.

## Separate provider evidence

The dependency source is e43b9d61a39a7d3c27772270493eeedefb920d49. Its separate original report is:

`validation/linux-ns-time-pair-native-8180/actual-01/actual-result.json`,
blob `3e2cbac17238defde49c0ba6d88a838451579d7a`,4,236bytes,
SHA256 `19de17f16739c3e2a98b91581514ae825dca9ac24cdb5310cd47cfb75b499b91`.

That report records one C compile/link driver, one successful unit process,312840 provider calls, complete2476-byte HIA text and672-byte metadata matching in the linked image, and finite component native behavior. It explicitly excludes exhaustive s64 testing, actual kernel caller adoption and whole-system closure. This author read the complete report as data and did not rerun the provider or requalify the full original native packet.

The new module's status remains source-only with a pure-model pass. Linking its import, observing its native ABI, exercising a real clock caller and admitting a kernel service remain separate work. The stopped ordinary32 owner/loading/guest paths were not resumed.
