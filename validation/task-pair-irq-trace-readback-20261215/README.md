# Fourth task-pair IRQ trace: original data and pure-model readback

[Readback run 49428746835](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49428746835),
job 152147999686, passed on diagnostic source
af58d1d11b3d829f973cab1dabc05b3b88dfec0e. It read the fixed original fourth
failure ZIP and made six source-bound Python transition calls. It made zero new
compiler, native-subject or guest invocations.

The complete 148,216-byte API job log is retained. The original ZIP has
74,106,373 bytes and SHA256
390690b7884bb2749f5b5b546d03d8dac4ab64ea0a62a2dee069a7fb28d56719.
All 4,252 members were inventoried; 208 original source files and 411 archived
source snapshots were compared before model import. All six transitions on
the actual raw/before-authority/before-page inputs exactly matched their
complete recorded rows. These are Python calculations on existing data, not
six new HIA calls or independent instruction-history proofs.

## Observed boundary

The original failed history had completed the nohang row and failed on the IRQ
row. The source-bound readback establishes:

| Item | Original observed value |
| --- | --- |
| Started original guests | 1 |
| Qualified original owner entries | Unknown |
| Raw trace counter | 6; not promoted to qualified owner count |
| Complete trace extent | 178,176 bytes |
| Occupied row indices | 0 through 5 |
| Actual IRQ RIP | 0x40003c |
| Prior saved parent RIP | 0x40003c |
| Actual saved IRQ RFLAGS | 0x10246 |
| Prior parent RFLAGS | 0x246 |
| Unhinted prepared IRQ RIP | 0x400063 |

The prior saved parent frame differs from the actual IRQ raw frame only at
frame byte 138, where RF bit 16 changes from zero to one. Because actual IRQ RIP
already equals the prior saved RIP, the unchanged RIP-hinted interpreter stops
before executing any user instruction. Its predicted frame therefore lacks RF.
Source-based reconstruction places the remaining strict-row differences at
bytes 202, 5738 and 6218: the same RF bit in raw-before, raw-after and the newly
saved parent frame. This last localization is explicit source reasoning; the
full strict history was not reexecuted by this diagnostic.

The prepared IRQ row uses no observed RIP hint. Its difference at RIP is retained
as context and is not mislabeled as the original strict-history failure.

The two complete 11,136-byte IRQ rows are committed as binary files: original
observed and unhinted prepared. The printed receipt, six detailed region/byte
comparisons, original attempt, original failure report and trace summary are
retained with the original log. Full original ZIP, all 428 selected members,
all trace rows and linked ELFs remain in the diagnostic artifact identified by
api-artifact-summaries.json. They are not falsely described as all committed
inside this evidence directory.

## Fixed QEMU source support

The five primary bodies under qemu-primary/ are exact bytes from QEMU commit
98f88efe8f07067667b8d9b1a5ce9551d34036c1, with path, Git blob, SHA256 and URL in
primary-sources.json. Their original license notices are retained.

- tcg/seg_helper.c classifies vector 0x20 through exception_is_fault()'s
  default return. do_interrupt64() uses that result when is_int is zero,
  and ORs RF_MASK into the flags before pushing the interrupt frame.
  The is_hw parameter does not bypass that set_rf computation.
- tcg/translate.c clears RF in gen_eob() when the translation block started
  with HF_RF_MASK. Its ordinary jump paths use that end-of-block handling.
- tcg/helper-tcg.h also clears RF in do_end_instruction(), which is the
  corresponding completion helper for special block exits.
- tcg/system/seg_helper.c explicitly clears RF both from saved R11 and active
  flags in the long-mode SYSCALL helper.
- cpu.h defines RF_MASK and HF_RF_SHIFT as bit 16.

These are facts about the fixed QEMU source used by this guest campaign. They
do not justify masking observed flags, copying RF from the observed frame, or
claiming one behavior for every real x86 processor. The next model change must
predict the captured flags and resumed normal-path flags explicitly and retain
the full byte comparison.

The diagnostic also reports the linked .text bytes as equal to the original
kernel dump. Its broad .rodata comparison is unequal; that section starts at
the GDT and includes runtime descriptor changes. The separate original GDT
bytes still show the required type-11 TSS memory descriptor. This evidence does
not claim whole .rodata equality.

## Qualification remains pending

The original run remains FAIL. The actual owner count remains unknown. The
diagnostic does not rerun the strict history, invoke native providers, alter the
guest, or qualify default wait4. A revised model needs read-only replay of the
original complete six-row history before a fresh full normal matrix. All
16 normal boots and all four fixed stack proofs remain required.
