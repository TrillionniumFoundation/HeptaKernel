# Linux committed-as batch calculation in HIA

The new `src/linux_vm_committed_as_batch.hepta` implements the numeric assignment made by `mm_compute_batch()` for the explicit SMP, x86-64 LP64 profile. It returns a batch threshold from the policy, RAM-page count and present-CPU count supplied in one stable record. This gives the memory accounting path its upstream batch calculation alongside the existing commit-limit and admission snapshots.

The source and interface are separate from live publication. The component writes its caller-owned result buffer. Integrating `vm_committed_as_batch`, the actual CPU/RAM observations and per-CPU counter synchronization remains a further step.

## Fixed upstream behavior

The source relation uses [Linux mm/mm_init.c at the fixed baseline](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/mm/mm_init.c), with the complete original file retained under `validation/linux-vm-committed-as-batch-source-8180/inputs/linux/mm/mm_init.c`. The baseline is Linux 7.3.4, commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`.

For a positive count `n`, RAM pages `R` and policy `p`, the SMP calculation is:

```text
q = floor(R / n)
m = min(floor(q / (256 if p == 2 else 4)), INT_MAX)
c = max(2 * n, 32)                         [actual configured x86 domain]
batch = max(m, c)
```

The strict policy uses division by **256** exactly. The informal percentage in the original comment does not change the divisor. The two divisions retain their left-associative integer order. The memory result is capped before the final signed comparison.

The configured x86-64 CPU domain matters. The frozen [x86 Kconfig](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/arch/x86/Kconfig) bounds `NR_CPUS` at 8,192 with `CPUMASK_OFFSTACK` and 512 without it. A real positive `num_present_cpus()` observation is at most the configured limit, so doubling it does not overflow a signed 32-bit integer. [cpumask.h](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/cpumask.h) supplies the present-mask population count.

The numeric interface additionally admits counts through `INT_MAX`. This is an explicitly synthetic extension. In that extension the CPU term is `max(signed32(2*n modulo 2^32), 32)`. The implementation computes the wide product and selects 32 when its bit31 is set, preserving that wrapped signed rule. Counts above the configured x86 limit are never represented as observed physical CPUs.

The pinned Linux Makefile contains `-fno-strict-overflow`. The [GCC option documentation](https://gcc.gnu.org/onlinedocs/gcc/Code-Gen-Options.html) explains the corresponding signed wrapping semantics. This context describes the synthetic extension; the actual x86 CPU range already avoids the overflow case.

Without `CONFIG_SMP`, [mman.h](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/mman.h) defines the batch as zero and uses an empty helper. That UP configuration is outside this SMP component.

## Byte interface

The one public export is `native_linux_vm_committed_as_batch_snapshot(readbuf, mutbuf) -> u32`. The two views occupy four machine argument words under the existing link-views contract.

| Buffer | Offset | Length | Meaning |
| --- | ---: | ---: | --- |
| Input | 0 | 8 | Policy, low32 int bits; upper32 ignored |
| Input | 8 | 8 | RAM pages as unsigned-long64 |
| Input | 16 | 8 | Present-CPU numeric count, low32 bits; upper32 ignored |
| Output | 0 | 8 | Zero-extended nonnegative s32 batch, little endian |

Input length must be exactly 24 and output length exactly 8. Status 1 reports a shape refusal with no record-byte reads or writes. Status 2 reports an invalid low32 CPU count, zero or greater than `INT_MAX`; this path reads only bytes16..23 and leaves the output unchanged. Status 0 reads input words in order16,0,8 and writes all eight output bytes.

These are private component statuses. The original Linux helper returns void. Successful results always lie in32..`INT_MAX`.

The caller supplies stable, allocated, disjoint views and exclusive output access. The source checks lengths and arithmetic domain; it does not authenticate a CPU mask, RAM lifetime, MM ownership or the provenance of the policy. Its numeric record also does not reproduce the live observation timing of the C helper.

## Exact division using existing HIA operations

The private divider consumes the 64 numerator bits from most significant to least significant. After consuming `k` bits, it maintains:

```text
consumed_prefix = quotient * divisor + remainder
0 <= remainder < divisor
remaining = 64 - k
```

The next trial remainder is `2*remainder + next_bit`. Because the divisor is at most `2^31-1`, this trial is at most 4,294,967,293 and fits in u64. One conditional subtraction produces the next valid remainder and quotient bit. The quotient shift also fits because at most 63 bits have been consumed before any transition. The nonzero remaining guard keeps every source shift within0..63 and guarantees exactly64 transitions.

This is a written induction covering all admitted numerators and counts. It introduces no division opcode or backend change. The two new private functions that use checked shifts explicitly declare the original trap effect. The original 2,403-byte read/write helper suffix is retained byte for byte.

Literal source inventory is five functions, 31 blocks, one export and six local call sites. No imports are present. The expected metadata is one 320-byte record plus the 32-byte header, or352 bytes, with `HIALVW01`, argument types6/7, result3, effects14 and contract1. Those are source expectations until the original compiler produces an object.

## Derived examples

The following values are arithmetic examples, not executed HIA results:

| Policy | RAM pages | Count | Result | Domain |
| ---: | ---: | ---: | ---: | --- |
| 2 | 0 | 1 | 32 | Real count domain |
| 2 | 0 | 17 | 34 | Real count domain |
| 2 | 16,777,216 | 64 | 1,024 | Real count domain |
| 0 | 16,777,216 | 64 | 65,536 | Real count domain |
| 2 | 4,294,967,296 | 8,192 | 16,384 | Configured x86 maximum |
| 1 | 4,294,967,296 | 8,192 | 131,072 | Configured x86 maximum |
| 2 | 0 | 1,073,741,823 | 2,147,483,646 | Synthetic wrap32 extension |
| 2 | 0 | 1,073,741,824 | 32 | Synthetic wrap32 extension |

The machine-readable relation retains all primary input identities, the integer derivation and additional boundary examples. All u64 example values are stored as decimal strings.

## Validation and integration

The current stage is complete HIA source reading and mathematical review. No candidate source-model run, original compilation or native call has occurred. The next checks use the unchanged original17640 model and original58c views compiler, retaining complete raw buffers, access receipts and object bytes. Finite model results and original object qualification remain separate gates.

The original [policy handler in mm/util.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/mm/util.c) also constrains integration: it computes the batch for the intended policy and synchronizes counters when entering strict policy before publishing that policy. The initialization and memory-hotplug notifier in `mm_init.c` are further consumers. Authentic snapshots, global batch publication, those synchronization relationships and runtime ownership must be implemented and qualified together.

Full Linux acceptance remains HOLD. This component supplies the precise numeric threshold calculation; process lifecycle, general VM, SMP/RCU, filesystems, networking, drivers, architecture coverage and workload acceptance remain in the full rewrite ledger.
