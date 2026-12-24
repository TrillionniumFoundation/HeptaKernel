# Actual PC/Q35 guest PIT interrupt within compact HIA PMM lease

This is a separate Multiboot ring-0 fixture of the unchanged compact-v2 HIA machine text, not the default kernel allocator. The independent assembly observer performs long-mode paging and boot, real PIT/PIC setup, page-fault/interrupt delivery and physical page observations; the tested allocation/release/credential operation is the actual native HIA `f0`.

The guest has a real 16,384-byte stack mapped with 4-KiB pages; both adjacent page-table entries are absent. The independent observer deliberately probes each guard and requires genuine not-present #PF at the exact expected address and instruction, then resumes. It reserves 4,096 bytes of the foreground caller stack and checks all reserve bytes after native/interrupt execution. A stack canary reports the lowest untouched portion, supplementing the real guard rather than claiming an exact initialized-byte high-water mark.

The original qualified QEMU Debian 10.0.13 runtime manifest, wrapper, binary and all 169 listed runtime members' sizes, modes and SHA-256 are reread before and after guest execution. The exact qualified kernel-profile compiler compiles every native variant twice with empty PATH, identical objects and no undefined symbols or relocations. The linked native text and ELF32 conversion are checked byte-for-byte; both foreground and IRQ rel32 call sites must resolve exactly to `f0`. The linker aligns native input text before defining the measured interval, so the interrupted RIP range is exactly the native object text, not input alignment padding. The compact 4,008-byte raw native bound and 16,144/16,384 conservative stack gate are also rerun.

## Actual caller and hardware interaction

The observer parses the guest's actual Multiboot E820 map, requires both disjoint 32-KiB physical test zones wholly within available RAM and without overlapping non-available entries, and picks pages outside its resident fixture. It performs 20,000 ordinary claim/credential/check/pre-cancel/release/stale-release rounds on the first eligible real page, writes/reads the actual identity-mapped returned physical page each round, and validates packed metadata and token/guard checks. It then claims **all thirteen distinct nonreserved frames across both zones**, checks first-fit address, writes/reads each actual returned page, checks no-space, and releases them all. It executes drained recovery and the near-epoch outstanding-frame drain, refused new claim, incarnation reset and stale-token refusal.

A real asynchronous PIT IRQ is remapped to IDT vector 32 and delivered with IF set on the single BSP. The observer reads the actual interrupted RIP from the hardware frame. If RIP is in the exact native text interval **and the same owner lock is held**, the handler snapshots all 176 owner bytes, calls the real HIA query on that owner using the same 16-KiB stack, requires exact BUSY status and all 176 owner bytes unchanged, acknowledges the PIC, and executes IRETQ. The interrupted outer HIA operation resumes and its actual physical/state checks continue. No cooperative simulated interrupt or result interpreter participates.

The fixture runs on QEMU PC/32MiB and Q35/64MiB, both with `-smp 1` and TCG. Native token-no-store and stale-credential check bypass variants are separately compiled, linked and rejected in both machines. Two independent observer controls (interrupts disabled; absent lower guard deliberately removed) are also rejected on both machines. A fake IRQ return replacing the native CALL is rejected by the actual static call-target gate **before** guest execution.

```sh
python3 -I -S -B tests/pmm_lease_compact_interrupt_qemu.py \
  --kernel-compiler-dir "$KERNEL_COMPILER_DIR" \
  --qemu-wrapper "$QUALIFIED_QEMU/run-qemu" \
  --qemu-binary "$QUALIFIED_QEMU/usr/bin/qemu-system-x86_64" \
  --output "$EVIDENCE"
```

Actual final PC and Q35 executions passed with 20,013 physical writes/readbacks per guest (20,000 on the repeated first page plus thirteen different cross-zone frames), two genuine guard faults and complete caller-reserve protection on each. Both delivered IRQs within the exact native text and nested real BUSY calls with complete owner snapshots; see the exact counter evidence. The first integrated binding check correctly refused an input alignment gap before the native start symbol; explicit alignment fixed that source, and all final positive and negative guest executions were fresh.

This establishes a bounded, real, single-BSP ring-0 PMM lease/PIT/stack interaction fixture under the stated caller and physical-range preconditions. It does not verify SMP/AP concurrent guests, arbitrary IRQ/NMI nesting, the actual Linux allocator or kernel default caller, DMA/TLB revocation, authenticated caller identity, or crash recovery. Full Linux acceptance remains HOLD.
