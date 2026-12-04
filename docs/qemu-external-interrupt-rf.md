# External-interrupt RF comparison

This isolated experiment diagnoses the RF-frame blocker recorded in
`validation/privileged-integration-20261203/`. It does not change the native
IRQ entry's accepted RFLAGS mask or any compiler pin.

## Reproduced stock behavior

The independent assembly observer delivers a real PIC/PIT interrupt after
STI/HLT, executes INT3 and UD2, and reads an unmapped page. It records the actual
saved RFLAGS, checks each saved RIP, and checks the page-fault address/error.
The same ELF32 container executes on PC and Q35. The expected architectural
values and locally reproduced QEMU 10.0.13 values are:

| Event | Expected saved RFLAGS | Stock observation |
| --- | --- | --- |
| External IRQ0 after HLT | `0x246` | `0x10246` |
| INT3 trap | `0x46` | `0x46` |
| UD2 fault | `0x10046` | `0x10046` |
| Supervisor unmapped-read page fault | `0x10046` | `0x10046` |

Intel documents that ordinary hardware interrupts between instructions retain
the previous RF value, while fault-class exceptions other than instruction
breakpoints save RF=1. See the RF handling under instruction-breakpoint
exceptions in the [Intel SDM](https://cdrdv2-public.intel.com/671200/325462-sdm-vol-1-2abcd-3abcd.pdf)
and the [current official manual collection](https://www.intel.com/content/www/us/en/developer/articles/technical/intel-sdm.html).
Partial REP-string execution has separate rules and is outside this fixture.

The unchanged native two-CPU admission test also reproduces its original
refusal on the stock emulator, with the same native image hash. Either one or
both CPUs can print `A` before debug-exit terminates the VM; both cases retain
exit 37 and the failed native gate, rather than becoming a qualified kernel
result.

## Controlled candidate and negative control

`tools/build_qemu_rf_comparison.py` locks the complete QEMU 10.0.13 release
archive and `target/i386/tcg/seg_helper.c` by SHA-256. The stock source calls
`exception_is_fault(intno)` in both interrupt-delivery paths without excluding
hardware interrupts. The [upstream source](https://github.com/qemu/qemu/blob/v10.0.13/target/i386/tcg/seg_helper.c)
and [original RF change](https://patchew.org/QEMU/20240608083415.2769160-1-pbonzini@redhat.com/20240608083415.2769160-2-pbonzini@redhat.com/)
provide the implementation history.

The builder retains three separate executables:

1. Unchanged release source.
2. A two-line candidate that requires `!is_hw` before classifying the vector
   as a fault. It retains normal fault RF behavior.
3. A compiled negative control that suppresses all added fault RF values.
   Its IRQ can look correct, but the independent UD2 and page-fault checks
   must reject its semantics.

Both matching source paths are corrected, but these fixtures execute long-mode
delivery only. The protected-mode delivery path remains unqualified by this
experiment.

The full comparison requires six exact CPU-frame observations and all 22
unchanged native two-CPU admission cases on the candidate emulator. The native
image and complete native objects must match the corresponding stock run;
all executable inputs and compiler identities are reread before PASS.
Timeout, an unrelated fault or a partial report cannot qualify the candidate.

## Commands and status

```sh
python -B tools/build_qemu_rf_comparison.py --output /fresh/qemu-rf --jobs 2
python -B tests/test_qemu_rf_comparison.py --build /fresh/qemu-rf \
  --compiler-dir .toolchain/kernel-compiler --output build/qemu-rf-comparison
```

The dedicated workflow builds and compares all three models. A stock-only
characterization is available with `--stock-qemu`; its report explicitly uses
`STOCK_RF_DISCREPANCY_REPRODUCED` and `comparison_complete=false`.

At this checkpoint the stock discrepancy has been reproduced locally; the
corrected-model comparison is awaiting independent CI. The original stock
failure remains open until that comparison finishes. Physical hardware,
arbitrary interrupt timing, REP behavior and complete Linux acceptance remain
unqualified. This experiment is not an upstream QEMU release or a replacement
of the emulator used by unrelated project gates.
