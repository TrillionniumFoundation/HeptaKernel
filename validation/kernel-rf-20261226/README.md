# Fresh kernel-RF compiler and complete contract campaign

The existing separately locked RF compiler was bootstrapped from the clean pinned
Hepta checkout. All seven release identities matched; qualification-only was not
used. Three native generations and two empty-PATH rebuilds completed. Forty-six
malformed programs were refused, and eight old-profile complete objects remained
byte-identical. No old source, compiler, lock, fixture or 497-byte IRQ entry changed.

The original RF HIA source was compiled twice more with the qualified compiler.
The whole 586-byte text section is unchanged by the hia_irq_entry symbol alias;
the sole exported direct IRQ wrapper begins at offset 24 and occupies 562 bytes.

The unchanged original contract test ran all 172 cases on both PC and Q35: 344
actual boots passed (18 positive, 324 precise guard refusals, 2 missing-RF
breakpoint controls). The test supplies synthetic five-word frames. Its real
exception and breakpoint observations do not themselves prove external IRQ
delivery or an owner handoff. That gate is a separate actual owner IRQ campaign.

Saved readback revalidated 2,238 files and all raw frame, hardware-trace, object,
ELF, source, command and result relationships without rerunning a guest. Three
copied report controls rejected an omitted RF breakpoint, altered captured RF
and a forged exact guard site. The reader and controls are additive files.

The pre-frame-null, pre-frame-canonical and pre-frame-end guards are not claimed
as exercised: this contract requires a mapped, exclusive lower-half capture
stack before the entry's pushes. The original reports preserve that limitation.

The archive retains the complete fresh RF compiler qualification directory,
provider outputs, all 344 guest artifacts, raw logs, source snapshots, commands,
saved verification and controls. It also includes the signed QEMU runtime report
and wrapper. QEMU runtime packages, the clean upstream checkout, the separate
base compiler directory and original absolute dependency paths remain external
replay requirements. Absolute report paths were not rewritten. This is an
evidence bundle, not a claim of arbitrary relocated standalone replay.
