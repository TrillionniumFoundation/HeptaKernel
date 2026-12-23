# Clockevent delta-to-nanoseconds native adapter

This source-only candidate prepares an ordinary-buffer adapter for both
supplied-value clockevent exports and adds the exact Linux-source alias
required by the generic source reader. The original R2 HIA, independent
reference, corpus, interpreter and nineteen source-control methods remain
byte-for-byte unchanged. Those earlier controls are not rerun.

Sixteen new pure controls are proposed: fourteen inspect adapter data and
interfaces, and two inspect the complete author/ABI compatibility change.
There is no compiler, decoder, gate, library load, native call, guest or
default-runtime credit. Only the independently reviewed exact request may
execute these new controls.

## ABI and complete output

| Entry | Input words | Output | Flat ABI words |
| --- | --- | --- | --- |
| native_linux_clockevent_delta2ns_v1 | raw_latch, raw_mult, raw_shift | writable 16 bytes | 5 |
| native_linux_cev_delta2ns_v1 | raw_latch, raw_mult, raw_shift, raw_ismax | writable 16 bytes | 6 |

Parameter codes are [1,1,1,7] and [1,1,1,1,7]. Both return a full u64 status,
use result code 1, effect mask 12, metadata contract 1, and no imports.
One object with two records has one 32-byte header plus two 320-byte records:
672 bytes. This remains a source expectation pending actual compilation.

Both entries publish the entire sixteen-byte output: little-endian nanoseconds
at bytes 0..7 and the corrected multiplier at bytes 8..15. The status is
separate from these values. The caller applies the returned zero-to-one
multiplier correction to any device state outside this supplied-value API.
Latch uses all 64 bits; multiplier and shift normalize to low32; every nonzero
raw ismax word is true. Shape refusal precedes the normalized shift limit.
A negative result preserves the complete output.

This adapter has no clock read, device mutation, scheduling, ownership,
guest or default-runtime role. It preserves full_linux_acceptance=HOLD and
default_runtime_integrated=false.

## Exact corpus mapping

tests/linux_clockevent_delta2ns_native_cases.py exports COMPONENT, EXPORTS,
PLANNED_ALIGNMENTS, AUTHOR_DATA_PINS, clone_args(), selected_cases(),
expected(), _checked_pin() and author_data_paths().

selected_cases() reads the unchanged source cases() and retains id, export,
values and output_length in original row order. It adds entry, args and
output_index for the existing generic observer. It does not relabel, remove
duplicate stimuli, normalize raw words, or invent arithmetic expectations.

All 7,278 original rows remain: 2,238 minimum-entry and 5,040 bounded-entry
rows. Each gets a fresh bytearray of exactly output_length bytes, initially
(109 + 17 * row_index + 29 * byte_offset) modulo 256. Complete raw scalar
arguments are retained. output_index is respectively 3 or 4.

clone_args() accepts a list or tuple of three or four exact Python integers
in the u64 range followed by bytes, bytearray or a one-dimensional contiguous
B-format memoryview. It rejects bool, float, out-of-range words, non-byte
formats and strided views, and always returns an independently owned output.
Python carrier rejections are not observed Linux errno results.

expected() calls the unchanged independent evaluate() with the exact entry,
full scalar tuple and output length. Success replaces the complete output;
refusal preserves the copied output. All caller inputs remain unchanged.
No HIA interpreter or generic native module is imported by the adapter.

Controls bind every original row and complete output, eighteen existing
literal outputs, raw high bits, noncanonical boolean words, full latch,
shape/shift refusals and cloned-buffer guards. Those guards are Python data
only and carry no machine alignment or memory-safety qualification.

## Exact data closure and minimal ABI compatibility

The author has thirteen exact data pins: eleven Linux files, the unchanged
mult_shift parent HIA and unchanged Disjoint toolchain lock. Every pin keeps
its complete Git/SHA256/byte-length/mode checks. Other components return an
empty set before root conversion or file I/O.

The Linux subset comes from the source lock's explicit files[].local_path,
matched to corresponding author pins with full bytes/SHA/Git/mode equality.
No repository-field heuristic is used: the author pin rows need not contain
that field. Overlapping paths are deduplicated only after both readers'
identity checks.

The ABI adds exactly one member:

    "linux_reference": {
      "commit": "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
      "lock": "compatibility/native-linux-clockevent-delta2ns-v1-linux-source-lock.json"
    }

The old linux_commit and linux_source_lock fields remain and equal the alias.
All other fields and original bytes outside this insertion remain unchanged.
The author's sole change is the matching literal insertion inside ABI_BASE;
all functions, PINS, HIA-generation text, Linux definitions, source lock and
CLI stay unchanged. canonical(ABI_BASE) equals the new ABI, and verify()
regenerates the same entire HIA and source lock.

Complete R2 parents are retained as data:
tests/fixtures/linux_clockevent_delta2ns_native/author.parent.py.txt and
tests/fixtures/linux_clockevent_delta2ns_native/abi.parent.json.
They are never imported or executed. Two narrow controls check whole-file
forward/inverse equality, canonical verification, the independent 672-byte
formula, and refusal of missing/wrong aliases, an unrelated field mutation,
a doubled metadata header, and an unrelated author function change.

## Isolated source checks

The candidate retains all original 24 files except the two explicit
compatibility replacements, then adds adapter/control/guide and two complete
parent fixtures: 29 physical files. The original R2 tree is read before and
after preparation without any write.

The proposed functional read set is 24 files and the import closure is five
modules: adapter, new controls, original cases, original reference, compatible
author. The old interpreter, old nineteen-control module, interpreter-parent
fixture and two guides stay in the physical inventory but are not functional
reads or executed modules. Actual audit observations must establish these
planned sets; source counts are not native closure counts.

The outer audit is a whole-file derivative of the reviewed limits-adapter
observer. It requires isolated Python, no site/bytecode/optimization, exact
driver and manifest identities, fresh canonical output outside source, full
source byte/mode checks, declared project reads/imports, and an execution
barrier. It rejects machine/process/network execution and undeclared code.
The original nineteen controls and interpreter remain explicitly forbidden.

It retains all 7,278 original-model observations as JSONL with complete u64
integers, exact input/output bytes and original labels, plus pin/carrier
refusals, command/environment, full stdout/stderr and authoritative status.
Original JSON bytes are preserved when packaging.

## Future ordinary integration

The shared registry must add this component and two exports and map CORPUS
to the adapter for both cases and reference. source_paths() must include all
thirteen author pins alongside the lock, HIA/ABI and recursive Python closure.
The existing u64 static-admission branch can describe the exact 5/6-word
signatures; this design does not require a gate or general type-policy change.

The campaign needs an explicit component-specific alignment set 0..7.
That plan is 58,224 calls: 17,904 minimum-entry and 40,320 bounded-entry,
with 116,448 attempt/return events if all return. Every call has a view;
there are no scalar-only repetitions to describe as alignment checks.

A future cohort must independently qualify the actual object, all-export
text/ABI/stack, sealed admission, raw return, entire output and guards, source
closure, tools, complete native observations and saved replay. These are
requirements, not results of this candidate. Shared native/static helpers,
Make and workflow files are outside its mutation scope.
