# Native HIA terminal interrupt-state observer

`src/x86_owner_terminal_quiet_v1.hepta` adds a read-only native predicate for the
fixed, single-BSP terminal-owner fixture. Its exported `f0() -> u64` is renamed
to `hia_owner_terminal_quiet` without modifying the compiled machine text.
The predicate observes hardware state; the caller remains responsible for
stopping the timer, completing the last interrupt return, and leaving every
managed task stack before releasing the held owner lease.

## Native contract

The helper first requires IF to be clear, then checks the full 64-bit
`IA32_APIC_BASE` value before accessing the fixed xAPIC MMIO page. It checks
the BSP APIC ID, software-enable and priority state, masked timer vector,
stopped initial/current counts, every ISR and IRR bank, and both legacy PIC
masks. A final IF read precedes a successful return. It performs no interrupt
acknowledgement, timer write, lease mutation, or stack reclamation.

| Return | Observed condition |
| --- | --- |
| `0` | All required observations satisfied |
| `1` | IF set at entry or immediately before success |
| `2` | `IA32_APIC_BASE != 0xfee00900` |
| `3` | Architectural APIC ID is not zero |
| `4` | SVR differs from `0x1ff`, or TPR is nonzero |
| `5` | Timer LVT differs from masked vector `0x51` in one-shot or periodic mode |
| `6` | Initial or current timer count is nonzero |
| `7` | Any bit in the eight ISR banks is set |
| `8` | Any bit in the eight IRR banks is set |
| `9` | Either PIC mask differs from `0xff` |

The periodic bit is immaterial only when the timer is masked and both counts
are zero. TSC-deadline mode and other LVT bits are refused. The APIC ID check
uses its architectural upper byte. MMIO reads use 64-bit addresses and the
eight-bank helper advances by the architectural 16-byte register stride.

This is a bounded contract for the existing fixed-address, one-BSP fixture.
It does not establish an SMP grace period, exclude arbitrary external NMI/SMI
sources, or authorize reclaiming storage that another execution context can
still reference. The separate terminal caller must establish its own
nonreturning control-flow and storage conditions.

## Build and controls

`tools/build_x86_owner_terminal_quiet_v1.py` validates the locked kernel-TLB
compiler qualification and all seven compiler artifacts, executes that
compiler twice with an empty `PATH`, and requires identical ELF objects.
The independent ELF reader checks the complete text, the single public
export, absence of undefined imports and relocations, and absence of
allocated mutable state. Saved verification rechecks every source, compiler,
tool and object identity; it adds no guest execution.

```sh
python3 -I -S -B tools/build_x86_owner_terminal_quiet_v1.py \
  --compiler-dir /absolute/path/to/qualified-kernel-compiler \
  --output /absolute/path/to/new-quiet-build

python3 -I -S -B tools/build_x86_owner_terminal_quiet_v1.py \
  --verify /absolute/path/to/new-quiet-build/report.json

python3 -I -S -B tests/test_x86_owner_terminal_quiet_v1.py
```

The 2026-12-26 build reproduced the locked compiler
`b19fe9a9388a8f1fee38dda4549a7728ec88265d6cc51a571737afeb7e190a78`
and produced a 3,224-byte aliased object with SHA-256
`dd9d011b28b6919d73b245d0a6ab7df9acd0b72eddcbc36cc367966627031bdd`.
Its complete 2,618-byte text has SHA-256
`a3b1cedc57afb5c0c8cf66eb726aef6a6c9cedacb29bbf3fa18383658d6cc79c`.
The generated export wrapper is 39 bytes at text offset 2,579.

The 14 source-control test methods include all 512 individual ISR/IRR
bank-bit corruptions, all 64 APIC-base bit corruptions, full-width timer and
priority mutations, entry guard ordering, PIC masks, and the final IF read.
A bounded HIA source reader and a separate architectural-state predicate
agree on those cases. These are source/model controls, distinct from actual
native guest observations.

Six additional artifact controls check single-read receipt integrity,
malformed or changed identities, symbol-only aliasing, unexpected metadata,
imports, extra public exports, relocations and allocated state. All 20 test
methods pass. Their synthetic ELF inputs exercise the reader and add no
native execution credit.

The build report remains `COMPILED`, with two actual compiler invocations,
zero guest executions and zero privileged host calls. Runtime qualification,
default-profile promotion and full Linux acceptance remain unchanged.
