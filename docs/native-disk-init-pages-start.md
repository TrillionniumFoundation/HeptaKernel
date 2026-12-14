# Native initial ELF-page coordination

The ordinary HIA export native_disk_init_pages_start owns the phase, call
counter, result, and three summary publications around the complete unchanged
native_disk_init_elf_pages provider. Its three mutable roots are the 512-byte
runtime state, the existing 66,792-byte late aggregate beginning at startup,
and the 20,480-byte supervisor loader-alias view at guest address 0x610000.
Its five admitted physical backing pages may be noncontiguous. The coordinator
returns a u64 result and adds no privileged instruction.

## Admission and borrowed regions

The caller checks all three exact root lengths before reading or writing
state. It then reads the u64 file size at runtime offset 160 and requires it to
be at most 65,536. A root-shape mismatch or larger file size returns -22 as
u64, preserves every root byte, and makes no provider call. This explicit
larger-size refusal covers inputs outside the preceding exec-start admission
contract, including sizes whose addition to the 40-byte header would wrap.

For admitted sizes, the caller stores phase 8 at runtime offset 16 and
increments the late u64 counter at offset 752 with wrapping addition. It borrows
the complete envelope and work regions as disjoint mutable children, then
borrows a dynamic envelope prefix of exactly file_size + 40 bytes. The
unchanged provider receives that prefix, the full page root, and the work view.

| Region | Offset and extent |
| --- | --- |
| Runtime state | Exactly 512 bytes |
| Runtime phase | u64 at offset 16 |
| Runtime file size | u64 at offset 160; read only by the caller |
| Late aggregate | Exactly 66,792 bytes |
| Page work | Late [160,648), 488 bytes |
| Call counter | Late [752,760), u64 |
| Published result | Late [760,768), u64 |
| Envelope capacity | Late [1216,66792), 65,576 bytes |
| ELF file capacity | Late [1256,66792), 65,536 bytes |
| Provider envelope | Late [1216,1216 + file_size + 40) |
| Supervisor loader-alias page view | Exactly 20,480 bytes at guest 0x610000 |

Sizes below 176 still reach the original provider. Its own envelope-shape
refusal is preserved, including unchanged work bytes. The caller still
publishes that result and the retained work summary. The caller does not
clear work, envelope, or pages before the import.

## Publication after the provider

After the provider returns and both outer loans end, the caller zero-extends
its u32 result to u64 and stores it at late offset 760. It always publishes
all three summary words, including on provider refusal:

| Work summary source | Runtime destination | Meaning |
| --- | --- | --- |
| Late u64 at 624 | u64 at 80 | Plan-call count |
| Late u64 at 632 | u64 at 88 | Fill-call count |
| Late u64 at 616 | u64 at 208 | Page index |

The same complete result is returned without remapping. Provider mutations
survive both success and refusal; there is no outer rollback. The original
provider's existing partial-plan and partial-fill behavior remains intact.
Unchanged original-provider runs also preserve the entire immutable ELF
payload and unused envelope tail.

## Native component and host evidence

The component contains three complete objects: this caller, the unchanged
ELF-pages object containing both public plan and pages exports, and the
unchanged adapted fill object. Each compiles twice with its qualified native
profile. Admission uses the existing capacity-24 gate with six ABI records
and six imported rel32 calls. The builder binds every original object byte
and relocation into the loaded text and measures the transitive component
stack. Whole-image ownership and the fixed boot-stack policy remain separate
qualification requirements.

The host suite composes tests/test_disk_init_elf_pages.py's independent page
plan/fill oracle with the caller's phase, counter, and summary contract.
It freezes that oracle and all loaded repository support modules with the
tested sources. The production campaign requires these counts:

| Graph | Coordinator calls | Top-level provider evidence | Caller refusals |
| --- | ---: | --- | --- |
| Original HIA graph | 90 | 66 admitted ELF-pages calls | 16 shape, 8 oversized file |
| Controlled C observer | 88 | 64 observed imports | 16 shape, 8 oversized file |

The original provider is uninstrumented, so its admitted-call count comes from
accepted caller bounds. Controlled imports are counted from the C observer's
retained call measurements. Nested plan/fill calls are not included in these
top-level counts.

The original graph covers file/BSS boundaries, a full 65,536-byte ELF image,
short envelopes, busy work across its subregions, malformed ELF headers,
late plan refusals, and replay refusal. Every call compares all 87,784 root
bytes and all six 32-byte guards. Short-envelope and busy-work refusals
specifically retain old work summaries and require their unconditional
publication.

The controlled import checks exact envelope, pages, and work addresses and
lengths. At call entry it observes phase 8, the incremented count, the previous
published result, and the previous runtime summaries. It writes distinctive
envelope, work, and page bytes on every return, including failure. Its
status/count/file-size matrix includes 0x80000000, 0xffffffff, both sides of
u64 count wrapping, a zero-byte file, and the maximum file size. It also
checks the last byte of the exact borrowed prefix and the page root.

Fourteen separately compiled callers alter phase, count, count location,
result location, prefix length, prefix start, work location, result width,
returned value, publication timing, each of the three summary sources, or
the maximum-file boundary. Every control must compile twice, link, and
execute against the observer, then disagree with the independent contract.
A compiler refusal fails the campaign. These calls receive separate control
counts and no original-provider credit.

The output directory retains all source and tool identities, original native
objects, observer compilation output, changed caller sources/objects/libraries,
the random seed, a before-call journal, complete guarded before/after traces,
and reports. The suite replays the complete trace without adding native-call
credit and rereads all source, object, library, and loaded-text identities.

~~~sh
python3 tests/disk_init_pages_start_build_support.py \
  --core-compiler path/to/core-compiler \
  --views-compiler-dir path/to/views-qualification \
  --disjoint-compiler-dir path/to/disjoint-qualification \
  --output build/disk-init-pages-start-component
python3 tests/test_disk_init_pages_start.py \
  --native-report build/disk-init-pages-start-component/report.json \
  --output build/disk-init-pages-start-component-host
~~~

These are required assertions for the campaign, not claims about an unexecuted
candidate. Component and host reports keep runtime qualification false,
guest executions zero, and full Linux acceptance HOLD. The runtime binder
must bind the supervisor alias, each physical backing page, and the complete
executable. Host pointer values alone prove neither guest mappings nor physical
ownership; retained predecessor and guest campaigns supply their own evidence.
