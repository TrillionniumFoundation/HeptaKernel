# Native descriptor activation in disk-init

The [default runtime](disk-init-runtime.md) reuses the existing native HIA IDTR and task-register
owners after its native descriptor-table constructor succeeds. The source
bodies stay unchanged:

| Source | Original export | Default-runtime export |
| --- | --- | --- |
| `src/x86_idt_activate.hepta` | `f0` | `native_disk_init_idt_activate` |
| `src/x86_tss_activate.hepta` | `f0` | `native_disk_init_tss_activate` |

`tests/disk_init_activation_support.py` compiles each source twice with the
locked kernel-profile compiler and an empty `PATH`, requires identical native
objects, and uses `objcopy --redefine-sym` to change only the public ELF symbol.
It checks the complete original and renamed text, zero external relocations,
source identity, compiler qualification and build-tool identities. Sealed
memfd readback binds the two returned object identities; the final runtime
linker must seal these same objects with its complete input collection for
the duration of linking. A completed compile is reported as `COMPILED`, with
no guest or privileged host execution claimed.

The machine-readable adoption contract is
`compatibility/disk-init-activation-abi.json`. This batch adopts existing
privileged HIA code; it does not introduce a new compiler profile or alter
the original native activation semantics.

The separately checked [user-context constructor](native-disk-init-user-context.md)
publishes the initial GS descriptor and user frame after the disk program and
stack are admitted. Together these changes give the current runtime eight
boot-graph objects and seven separate privileged objects, alongside its
32-object ordinary graph. They retain the existing admission gates.

## Caller and activation contract

The IDT owner accepts one u64 pointer to the ten-byte IDTR descriptor. It
requires IF=0 and a 16-byte-aligned pointer in the admitted lower canonical
address range. The caller supplies the actual linked `idt_ptr`, whose
immutable contents are limit 4,095 followed by the actual IDT base. The owner
then executes typed native `x86.idtr.load` and returns u64 zero. Invalid
pointer shape returns 6; enabled interrupts return 16 before activation.
The source does not validate every gate or prove pointer provenance; the
native descriptor constructor and final-image caller provide those checks.

The TSS owner accepts one u16 selector. With IF=0, it requires selector
`0x20` and reads the actual current TR before allowing activation. Current
TR must be zero. It executes typed native `x86.tr.load` and returns u64 zero;
an invalid selector returns 6, an already active TR returns 9, and enabled
interrupts return 16. The caller must already have the actual GDT active and
an admitted available 64-bit TSS descriptor at that selector.

Both calls execute at CPL0 after descriptor construction and before device
initialization or user entry. The architecture adapter checks the complete
64-bit return value after each call. It may proceed to TSS activation only
after IDT activation succeeds, and to later initialization only after both
succeed. Separate diagnostic words retain each call count and status.

This remains an exclusive bootstrap operation. The initial CPU mode switch,
GDTR setup, early page tables and stack are outside this adoption. There is
no asynchronous descriptor mutation, NMI/reentry qualification, general
interrupt-service implementation or recovery from arbitrary privileged CPU
faults. A successful activation does not itself demonstrate interrupt
delivery or a complete Linux task model.

## Independent CPU observation

The final table bytes alone cannot prove that the processor loaded them.
The external QMP observer therefore reads the actual HMP `info registers`
snapshot and checks these independent fields:

| CPU field | Required value |
| --- | --- |
| IDTR base | Linked `idt` symbol |
| IDTR limit | 4,095 |
| GDTR base | Linked `gdt` symbol |
| GDTR limit | 71 |
| TR selector | `0x20` |
| Cached TSS base | Linked `tss` symbol |
| Cached TSS limit | 103 |

The existing descriptor-memory observer separately requires the GDT TSS
descriptor to be busy (`0x8b`) after activation. The pinned QEMU build reports
`0x8900` in the hidden TR cache flags and labels that cached descriptor
`TSS64-avl`; it nevertheless sets the in-memory descriptor busy bit. The
observer treats the cached flags and GDT memory as separate evidence and
does not substitute one for the other.

`cpu_descriptor_state(text)` requires exactly one IDT, GDT and TR record.
`observe_cpu_tables(registers, symbols)` binds those parsed hardware values
to the frozen kernel's actual linked symbols. Missing or ambiguous records
cannot pass. Successful user programs and diagnosed early stops both retain
this CPU evidence, because descriptor activation occurs before memory and
filesystem admission.

## Existing qualification and new integration evidence

The two unchanged source bodies and complete newly compiled native objects
match the earlier IDT/TSS campaigns exactly:

| Owner | Original native-object SHA-256 | Native text bytes |
| --- | --- | ---: |
| IDT | `050fc9629b6d3cc73d1637477456255f300a13cf068f71da819094a747de35ed` | 665 |
| TSS | `9aae65423e3992af1811b17aa4555bab4c5c9bd7bb4d71e1a8f21b3404ae8424` | 628 |

The retained reports are
`validation/native-idt-pic-pit-20261204/hardware-report.json` and
`validation/native-tss-idt-pic-pit-20261204/hardware-report.json`.
They record 74 and 88 historical campaign observations respectively; those
counts include controls and do not describe new default-runtime boots.
Their fixture performs independent SIDT, STR and descriptor-memory readback.
IDT cases include omitted loading, wrong base/limit, enabled IF, null,
unaligned and high-address refusal. TSS cases include omitted LTR, enabled
IF, invalid/null/LDT selectors and repeated-activation refusal. The existing
`test-guest-native-tss-idt-pic-pit` target retains that separate fixture.

Default-runtime adoption requires its own exact-image evidence: all final
native text and both call sites must be bound, assembly LIDT/LTR fallbacks
must be absent, and actual PC/Q35 boots must report the hardware fields
above while preserving the disk-init runtime's ordinary and refused boot
behavior. Historical component campaigns and successful compile reports
cannot substitute for those new boots. Full Linux acceptance remains
**HOLD**.

## Retained 47-object default-runtime qualification

The integrated 47-object image
`4ea3eac6e2ee920a8a78c08978fb5be941c6ca993d1659fbdd619fdc52da8101`
passes thirty fresh PC/Q35 boots across runtime, read-only media and process
campaigns. Each boot executes both native activation owners once and retains
their exact zero statuses alongside raw QMP CPU state, descriptor operands,
full table bytes and GDT busy state. The final-image binder requires the
complete 64-bit status checks and both call targets. No inline LIDT/LTR
fallback remains in the architecture object.

Three initial boot attempts remain failed because the external observer
incorrectly assumed normalized LF when the QMP HMP string contained CRLF.
The fixed observer preserves the raw snapshot before parsing. Its permanent
`test-disk-init-activation-observer` regression accepts LF, CRLF and CR while
rejecting missing, duplicate, split and malformed records and every incorrect
hardware field. The
[retained evidence](../validation/native-disk-init-activation-context-20261211/README.md)
distinguishes these failures, the thirty qualified boots and archival replay.
