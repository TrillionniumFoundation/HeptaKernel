# Default PMM opt-in ABI: two-CPU metadata observer

This independent fixture links the same frozen default HIA allocator and
native serialized owner as the original foundation opt-in test. It uses the
existing fixed INIT/SIPI guest startup transport, with original-foundation-size
256KiB stacks per CPU and independent lower/upper no-present guard pages.
Interrupts stay disabled on both CPUs in this fixture. There is no physical
frame publication, address-space mapping change, TLB shootdown, or default
production integration. Allocated addresses are compared as metadata only.
The bootstrap code is a separate derivative of the prior compact-owner SMP
fixture; the existing compact-owner IRQ and production sources are unchanged.

Run the following in an environment with the original qualified compilers and
fixed QEMU capsule:

```sh
python3 -I -S -B tests/default_pmm_serialized_smp_qemu.py \
  --core-compiler /path/to/native-compiler \
  --kernel-compiler-dir /path/to/qualified-kernel-compiler \
  --qemu /path/to/capsule/run-qemu \
  --qemu-binary /path/to/capsule/usr/bin/qemu-system-x86_64 \
  --output /path/to/new-output
```

The actual [receipt](evidence/default-pmm-serialized-smp-actual.json) covers
both PC and Q35, true TCG multi-threaded two-CPU execution. Both CPUs verify
initial and local APIC identities (0/1), CR0/3/4, GDT, IDT, EFER and interrupt
state. Every original ABI request and reply is protected by guard words.
The independent atomic live-page set detects duplicate live claims, and
quiescent state checks compare all metadata, unused bytes, guards, registry
and exact lock generation. The 4KiB caller reserve is checked in full.
The original allocator text and HIA owner text are exactly present in each
guest. Relative calls and ELF32 text identity are verified.

Each actual positive guest completed 389 accepted original calls, 128 paired
two-page claims and releases, 128 legacy double-free refusals and one
partial-double-free refusal preserving all 8,256 bytes. Each completed 196
full metadata and owner checks, four real guard faults, and maintained
245,552 untouched low stack bytes per CPU. Actual attempts were 97,100 and
79,772 with 96,711 and 79,383 transport BUSY responses respectively. No
duplicate live claims or false success passed.

Ten actual negative guests (five variants each on PC and Q35) exited 35
rather than 33: missing SIPI, wrong AP identity, absent AP guard, native
no-store acquire and wrong bridge release extent. Their captured output is
retained in the receipt. The no-store and wrong-extent failures are detected
by the original ABI status observer; no successful result is fabricated.

This is not a physical two-CPU platform qualification or Linux scheduler
integration. TCG timing and BUSY counts are observations, not a performance
claim. Native owner interrupt policy, default allocator real SMP boot adoption,
physical frame lifetime/reuse and applicable TLB coherence, full Linux
behavior and production selection remain HOLD.
