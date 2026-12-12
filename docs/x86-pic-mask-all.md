# Native masking of both legacy PICs

`src/x86_pic_mask_all.hepta` supplies a native HIA operation that masks all
sixteen inputs of the initialized legacy dual-8259 controller. The existing
locked `hepta.hia.program.kernel-tlb.v1` compiler emits the machine code
directly. There is no assembler implementation or foreign helper inside the
subject object.

The operation exports `f0() -> u64` with the `privilege` effect. A caller may
rename the public ELF symbol when linking; its complete native text must stay
unchanged. The machine-readable contract is
`compatibility/x86-pic-mask-all-abi.json`.

## Operation and caller requirements

The caller must execute at CPL0 with exclusive ownership of two initialized
legacy PICs. Their data ports must be in ordinary interrupt-mask-register
mode. The source first reads RFLAGS. If IF is set, it returns 16 before any
port operation; it never changes IF itself.

With IF clear, HIA writes byte `0xff` to the master IMR at port `0x21`, then
to the slave IMR at port `0xa1`. It reads both registers back in the same
order and returns zero only when both observed values are exactly `0xff`.
Repeated calls are permitted. There is no selected IRQ to leave enabled.

| Result | Meaning |
| --- | --- |
| 0 | Both mask writes completed and both readbacks were `0xff` |
| 9 | A readback differed after the writes; the caller must stop |
| 16 | IF was enabled; the source refused before accessing either port |

A readback failure does not undo the writes or restore the previous masks.
The caller must not infer safe interrupt delivery from that result. Numerical
port constants do not establish ownership, presence of the devices, or
serialization with another CPU. Those remain platform and caller obligations.

This operation does not initialize or remap the controllers, issue EOI,
drain pending requests, alter PIT/APIC programming or mask NMI. Hardware IRQ
requests can change pending state while the operation executes; that state is
not frozen or compared by this component. It is not a general IRQ controller
driver or an SMP synchronization primitive. Full Linux acceptance remains
**HOLD**.

## Independent hardware observations

The dedicated campaign compiles the source twice with an empty `PATH`, using
the unchanged kernel compiler lock. Three malformed typed programs must be
refused: a missing privilege effect, an incorrectly typed port and an
incorrectly typed output value. It also verifies that the emitted object has
no undefined symbols or relocations.

The explicit non-HIA Multiboot fixture in
`tests/fixtures/x86_pic_mask_all.S` initializes only the test environment,
seeds the controller masks, invokes the native object and captures results.
It contains no success-result table. An external Python oracle checks its
complete binary observations, including the return value, before/after
RFLAGS and independent IMR reads.

Each PC and Q35 boot supplies ten distinct mask pairs. It invokes HIA twice
for every pair to check both the first publication and idempotent repetition.
A final call with IF enabled and all legacy IRQ lines already masked must
return 16 and preserve the observed masks and IF. This enabled-IF fixture
observes the refused result; it does not dynamically count port accesses.
The source's refusal-before-I/O ordering remains part of the bound native
implementation. The observer restores and reads back the original PIC masks
before terminating its own emulator.

Two separately compiled control sources omit the master or slave write.
They use the same observer and disks are not involved. The external oracle
must detect both the incorrect hardware mask and the differing native result
on both boards. A crash, timeout, missing byte or malformed observation stream
cannot count as a detected control.

Every image retains its source identity, two identical compiler outputs,
complete native text, exact native call target and complete ELF64/ELF32
`PT_LOAD` byte equivalence. The emulator invoker and actual ELF identities
are recorded separately when a local loader wrapper is used. Original source,
toolchain and tool bytes are checked again after execution.

```sh
python3 -B tests/test_x86_pic_mask_all.py \
  --compiler-dir .toolchain/kernel-compiler \
  --qemu /absolute/path/to/qemu-system-x86_64 \
  --output build/pic-mask-all-new
```

For a script invoker, also supply `--qemu-elf /absolute/path/to/the/emulator`.
The output directory must be new. Its report distinguishes two production
boots from four compiled-control boots: 42 production calls comprise forty
successful mask publications and two enabled-IF refusals. All six guests
produce 126 complete call records. The runner does not execute privileged
instructions on the host or qualify physical hardware. Its standalone
campaign is distinct from the default-runtime campaign below.

## Default-runtime integration

The default boot calls this unchanged HIA body immediately after a successful
native CR3 reload and before clearing or initializing the device context.
The former assembly writes to ports `0x21` and `0xa1` are removed. A separate
16-byte record stores the call count and full-width native result; any
nonzero result branches to the existing stop path. Both ELF images bind the
exact count, call target, result store and 64-bit result guard. The image has
49 native objects and nineteen external native call sites.

The frozen-image campaign passes twelve runtime boots, six process boots
and four CR3-refusal boots on PC and Q35. The sixteen boots that reach this
owner preserve a raw QMP/HMP `info pic` snapshot and independently require
both hardware IMRs to be `ff`. Earlier refusal paths require an untouched
zero call record. The observer accepts either board's record order and
rejects malformed, duplicate, missing or incorrect mask values; eight
regression groups include all 510 other master/slave mask values.

The [complete qualification evidence](../validation/native-disk-init-pic-mask-20261212/README.md)
also contains the pinned standalone PIC and same-root CR3 campaigns.
Read-only media was not rerun for this checkpoint. General interrupt
routing, APIC support, physical-machine qualification and whole-Linux
acceptance remain open.
