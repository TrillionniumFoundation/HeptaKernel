# Native single-BSP HPET counter v1

## Qualified scope

The independent HPET image passed **four real QEMU guests**: pc and q35,
each with a zero initial counter and a nonzero 64-bit initial counter.
The final campaign executed **36 complete native export calls and 36
returns**: four initializations and 32 samples, all returning status zero.
The complete saved observations also passed a separate CLI replay with
subprocess and native-library execution disabled.

This closes the continuous counter-source component qualification. It does
not connect HPET to the production runtime, task identity, CPU intervals,
times, or getrusage. The component returns cycles and femtoseconds per
cycle, not nanoseconds or task CPU time. Its owner argument is an equality
handle, not authentication or a published clock incarnation. Full Linux
acceptance remains **HOLD**.

The existing runtime108 and runtime109 sources, physical pages, images and
execution-clock records were not changed. This standalone test image has
its own page tables, state, output, observations and stack.

## Source and native boundary

The subject is src/x86_hpet_counter_v1.hepta, authored by
tools/author_x86_hpet_counter_v1.py. The machine-readable contract is
compatibility/x86-hpet-counter-v1-abi.json.

The pinned kernel-tlb compiler was validated against the existing kernel
toolchain lock, including all three identical native compiler generations,
candidate source, all B1/B2/B3 images and the qualification report. Each
formal build invokes the locked compiler twice with an empty PATH and
requires identical complete ELF objects.

| Item | Final identity |
| --- | --- |
| Compiler SHA256 | b19fe9a9388a8f1fee38dda4549a7728ec88265d6cc51a571737afeb7e190a78 |
| Subject source bytes | 28,735 |
| Subject source SHA256 | ee4d34d9c9e71fcec942180d6c61127e4cbcb6a12f0a53c9feafdfb6646c0869 |
| Complete object bytes | 26,464 |
| Complete object SHA256 | 50a4a027937458067b222269937c6df2026159bd0576a2dd88ce40fc968176d5 |
| Complete native text bytes | 25,783 |
| Complete native text SHA256 | c79d7b720277183c9a0ae90191805f6cf11b8aed51f511d4170992983066032e |
| Exports | f0 initialize, f1 sample |
| Declared HIA functions | 11 |
| Actual reachable native functions | 13, including both export wrappers |
| External imports / relocations | 0 / 0 |

This legacy privileged profile does not emit a .hepta_abi metadata section.
Qualification binds the entire generated source, locked compiler, exact
export signatures and wrappers, complete object and both linked images.
It does not claim an ordinary-view metadata contract that this profile
lacks. No function or prefix is extracted from the object.

f0 takes four u64 SysV arguments:
state_address, state_bytes, owner_handle, hpet_base.
f1 takes five:
state_address, state_bytes, owner_handle, output_address, output_bytes.
Both return a complete u64 component status.

State is 512 bytes; sample output is 64 bytes. Both roots must be aligned
to eight bytes, resident and exclusively owned. The admitted numeric
range is [0x100000, 0x40000000). State and output must be disjoint actual
allocations, including physical backing. Numeric checks do not establish
ownership. The supported context is one BSP in CPL0 long mode, IF and DF
clear, no concurrent writer or nested NMI, PAE active, PCID and LA57
disabled, and a bound aligned CR3.

## Hardware contract

The primary register reference is the
[Intel HPET 1.0a specification](https://www.intel.com/content/dam/www/public/us/en/documents/technical-specifications/software-developers-hpet-spec-1-0a.pdf).
The implementation uses capability offset 0x0, configuration 0x10,
interrupt status 0x20, main counter 0xf0, and timer configuration
0x100 + 0x20*n. Capability bit 13 must advertise a 64-bit main counter.
Period is read from capability bits 63:32 and must be in
1..100000000 femtoseconds. The fixed trusted MMIO mapping is
0xfed00000..0xfed01000.

Initialization requires all state bytes to be zero. It validates capability,
a disabled main counter, disabled legacy replacement, clear timer interrupt
and FSB-enable bits, and no implemented pending interrupt-status bits.
The existing disabled counter becomes the epoch. The only subject hardware
write sets configuration bit zero while preserving the other bits.
The subject does not reset the counter or write timer configuration.

A counter read uses at most eight high-low-high attempts and accepts the
assembled value only when both high reads agree. Initialization rechecks
bindings around the enable boundary. Sampling validates complete owner
state, bound CR3, capability, configuration and timer configuration words,
then reads and rechecks the device before publication. Backward or wrapped
counters and sample-count overflow are refused.

All software refusals precede software state/output publication. Failure
after enabling hardware returns status 128 and requires the caller to
fail-stop; no hardware rollback is claimed. Initialization publishes magic
last, but this is not an atomic multiword publication protocol.

### State and sample layout

| State offset | Content |
| --- | --- |
| 0..31 | Magic HIAHPET1, version, owner handle, self address |
| 32..63 | HPET base, full capability, enabled configuration, period_fs |
| 64..95 | Epoch cycles, last cycles, sample count, implemented timer count |
| 96..127 | Bound CR3, original configuration, two zero reserved words |
| 128..383 | 32 complete timer configurations; unused slots zero |
| 384..511 | Zero padding |

The eight sample u64 words are: full current cycles, period_fs, full epoch
cycles, elapsed cycles, successful sample number, owner handle, full
capability, and enabled configuration.

| Status | Meaning |
| --- | --- |
| 0 | Success |
| 1 | Invalid shape, range, alignment or overlap |
| 2 | Unsupported execution context |
| 3 | Initialization state is not entirely empty |
| 4 | Invalid capability or period |
| 5 | Already enabled or legacy replacement active |
| 6 | Timer interrupt/FSB enable or implemented pending status |
| 7 | Counter did not stabilize within the bound |
| 8 | Hardware binding changed |
| 9 | Invalid state or mismatched owner |
| 10 | Sample count would overflow |
| 11 | Counter moved backward or wrapped |
| 128 | Post-enable hardware failure; caller must fail-stop |

The four normal guests exercise successful acquisition and retained
sampling. They are not an execution claim for every refusal branch.

## Independent test image and memory ownership

The fixture is tests/fixtures/x86_hpet_counter_v1.S, linked by its adjacent
.ld file. It enters long mode from Multiboot, keeps interrupts disabled,
and calls the complete subject exports directly. Assembly transports roots,
captures observations and sets only the legitimate disabled-counter test
seed; it does not implement the subject's validation or owner-state logic.

| Physical range | Exclusive test allocation |
| --- | --- |
| 0x100000 to below 0x1f0000 | Entry, fixture and entire native text |
| 0x200000..0x205000 | Five page-table pages |
| 0x210000..0x211000 | 512-byte state plus A5 guard |
| 0x211000..0x212000 | 64-byte output at offset 64 plus A5 guards |
| 0x212000..0x214000 | Eight full histories plus A5 tail |
| 0x214000..0x215000 | Independent hardware/context observations |
| 0x220000..0x230000 | 64 KiB stack, including 512-byte bottom guard |

Only the HPET 4 KiB page is mapped in the relevant high physical region.
The observer reads actual CR3 and all 2,560 page-table entries, permitting
only hardware accessed/dirty-bit changes. It walks both ends of the HPET
mapping and software allocations. HPET is identity mapped, supervisor-only,
writable, NX, and selects PAT index three with PWT/PCD set. Actual IA32_PAT
is captured and its selected entry is verified to be uncacheable. ELF
segment flags alone are not used as a PTE proof.

The unchanged complete native stack analyzer traverses both exports and
all 13 reachable native functions. The maximum export call needs
**8,688 bytes**, including the caller return slot. Required capacity is
3 * 8688 + 4096 = 30160 bytes; usable capacity above the guard is 65,024.
Checked trap sites remain recorded; no trap was observed in the normal
campaign. The complete fixture instructions are also checked for their
fixed stack initialization and direct calls.

Both ELF64 and loader ELF32 retain the entire native text and every address
symbol. ELF32 represents only the low 32 bits of the two explicitly named
64-bit absolute constants OWNER and COUNTER_SEED; complete values remain
bound in source and identical machine-code immediates. Actual high-seed
observations independently verify the full 64-bit counter.

## Actual results

The qualified emulator is QEMU 10.0.13, binary SHA256
d3c1a558ad220e77a4412048c8d96b44f8c2b41c7ad2a4ecfe522a4b122fe067.
Its existing isolation launcher verifies captured loader, libraries,
firmware, modules, interpreter and isolation producer. Each guest uses one
qemu64 CPU under TCG and records its exact command, including
-icount shift=0,align=off,sleep=off. These are actual emulated HPET MMIO
observations, not measurements on bare-metal hardware.

| Board | Epoch | Actual period_fs | Last cycle minus epoch after eight samples | Calls / returns |
| --- | --- | --- | --- | --- |
| pc | 0 | 10,000,000 | 9,202 | 9 / 9 |
| pc | 0x12345678fffffff0 | 10,000,000 | 9,202 | 9 / 9 |
| q35 | 0 | 10,000,000 | 9,202 | 9 / 9 |
| q35 | 0x12345678fffffff0 | 10,000,000 | 9,202 | 9 / 9 |

Each device advertised three timers. Initialization's retained counter was
epoch plus 84. Every sample progressed, lay inside the independent assembly
counter-read bracket, and matched every expected state/output byte.
High-seed cases crossed the low-32-bit wrap while preserving the full
counter. Period is consumed from capability, not hard-coded as the
subject's conversion factor.

Every complete trace contains exactly three writes: the fixture's two
disabled-counter seed halves, then the subject's main-counter enable.
No subsequent counter or timer configuration writes occur. Timer interrupt
and FSB enables remain zero, legacy replacement stays disabled, implemented
interrupt status stays clear, and the complete CPU interrupt/exception log
is empty. The counter advances while timer interrupt production is
disabled. An interrupt tick count is not used as elapsed CPU time.

The observer compares all original executable PT_LOAD bytes, complete
software state/output, all eight retained histories, hardware registers,
page tables and guards. Each guest retains a full 1,245,184-byte physical
memory snapshot, complete QMP messages, register dump, device trace,
interrupt log, command and process streams.

Final build report SHA256:
1c68db6bcd89af2ee84a3dd6b3c87a2863493f8822e73c5f82a6ec211f29f6ff.

Final four-guest report SHA256:
c992de0efbf8f786756cb3054b8b3c8eeaee8f222d1ff5cf6b37bbce09a349cf.

### Retained failed attempts

The first link checker rejected ELF32's representation of the high absolute
OWNER constant. The correction names only the two known constants and
retains every full-byte image and address-symbol check.

The first diagnostic PC guest returned from all nine subject calls, but
the final executable-segment comparison refused one changed byte: loading
the data segment set its GDT descriptor's architectural accessed bit.
The test image now presets descriptor accessed bits. No comparison was
relaxed, and the HIA source/object did not change. That guest remains a
failed qualification attempt and is excluded from the four qualified guests
and 36 qualified calls. Five guests and 45 export returns were captured
across the diagnostic and final campaigns.

## Reproduction and preserved originals

Use a new output directory for each build or execution:
```sh
python3 -I -S -B tools/build_x86_hpet_counter_v1.py \
  --toolchain /absolute/path/to/pinned/kernel-toolchain \
  --output /absolute/path/to/new-hpet-build

python3 -I -S -B tools/run_x86_hpet_counter_v1.py \
  --build-report /absolute/path/to/new-hpet-build/report.json \
  --qemu /absolute/path/to/qualified-isolated/run-qemu \
  --qemu-binary /absolute/path/to/qualified-runtime/usr/bin/qemu-system-x86_64 \
  --output /absolute/path/to/new-hpet-guests

python3 -I -S -B tools/run_x86_hpet_counter_v1.py \
  --replay /absolute/path/to/new-hpet-guests/report.json
```

Replay forbids subprocess and native-library execution. It rechecks stored
inputs, complete object/images, full stack proof and every saved hardware/
memory observation. Replay adds zero compiler invocations, target calls
or guests.

Publication directory:
validation/native-x86-hpet-counter-v1-20270101/.

The directory carries the complete originals archive, per-file index, full
build/guest reports, saved replay receipts and portable independent
readback. The archive also retains failed attempts and complete captured
compiler and QEMU provider files, rather than only summaries.
```sh
python3 -I -S -B tools/verify_x86_hpet_counter_v1_capsule.py \
  --archive validation/native-x86-hpet-counter-v1-20270101/originals.tar.xz \
  --index validation/native-x86-hpet-counter-v1-20270101/originals.index.json \
  --output /absolute/path/to/new-hpet-readback
```

The portable reader checks every member's bytes, mode and digest, recomputes
the archived compiler qualification and complete object/image/stack
bindings, and replays all four hardware observations with process execution
forbidden. Original reports and absolute path identities remain unchanged.
A separately checked location view selects the same original image bytes
inside the extraction directory; it is not a fresh build or execution
qualification.

No applicable AGENTS.md was found in the checked ancestry or isolated
source directory. This component task changed no production selector,
Make target, CI workflow, runtime108 or runtime109 file.

## Remaining production work

Production needs an independently owned HPET state allocation and explicit
supervisor UC MMIO mapping. Its current low-1-GiB mapping does not cover
0xfed00000. New state or page tables must not use old reserved padding.

A production clock adapter must establish a boot incarnation and convert
fixed-epoch elapsed cycles using observed period with exact overflow
handling. CPU accounting then needs real mode-transition producers,
current-task identity and lifecycle ownership, and syscall/IRQ/scheduling
entry and return connections. This component does not invent those
producers or treat host execution timestamps or interrupt counts as CPU
time.
