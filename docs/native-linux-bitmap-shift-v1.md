# Bounded generic Linux bitmap shifts, source candidate v1

## Scope and status

This candidate implements four explicit captured-byte value profiles:
`native_linux_bitmap_shift_left32_v1`, `native_linux_bitmap_shift_left64_v1`,
`native_linux_bitmap_shift_right32_v1`, and `native_linux_bitmap_shift_right64_v1`.
It is an unexecuted source candidate. No source suite, author, HIA interpreter,
compiler, native loader, native call, kernel, guest, or integration job has run
for these files. Parent results do not qualify this component.

The fixed upstream is gregkh/linux commit
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. The source lock preserves the full
23 original Linux files and 16 exact definition/prototype/macro excerpts with
their complete identities and original line numbers. The current project
inventory at main `bcfb6beaf3cb7d3272dc1ae2ef4cfd04a005f085` has 549 src leaves
and no Linux bitmap-shift component. The shared runner is unchanged.

## Exact upstream behavior and the selected path

The generic definitions are `lib/bitmap.c:93` (`__bitmap_shift_right`) and
`lib/bitmap.c:138` (`__bitmap_shift_left`), in original blob
`ed685127a1073b175f8a15352b59749b790dd8d4`. Both take unsigned-int shift and
nbits. The 32/64 profile chooses the numeric unsigned-long width; it is not
evidence of an executed 32-bit machine ABI.

Generic right shift masks the final source word before moving bits downward.
For E = ceil(nbits/W)*(W/8), its complete result is the E-byte little-endian
encoding of `(source_integer & ((1<<nbits)-1)) >> shift`.
Generic left shift shifts the complete E-byte source integer and truncates to
8E bits. It does not mask to nbits. Bits in the padded part of the final word
are therefore observable and can survive a shift that is at least nbits.

The public inline wrappers at `include/linux/bitmap.h:565` and `:575`
(original blob `7df1573a409c3c4959d119c337672965e27d5102`) have a
`small_const_nbits` branch. Its right branch agrees with the above mask-before
shift rule wherever its C shift is defined. Its left branch additionally
masks the result to nbits and can differ from generic left even when shift is
zero. This candidate binds the generic dynamic-nbits value path, not every
compile-time specialization of the public wrapper.

For example, W=32, nbits=1, source=ffffffff and shift=0 gives ffffffff for
generic left, 01000000 for generic right, and 01000000 for the small-constant
left specialization. With source=01000000 and shift=1, generic left gives
02000000 although shift>=nbits. The literal fixture includes counts 1,31,33,
63,65, zero and nonzero high tail bytes, and carries across both word widths.

## Explicit captured ABI and safe admission

Each export is `(captured:readbuf, destination:mutbuf, raw_shift:u64,
raw_nbits:u64) -> u64`, parameter codes [6,7,1,1], six flattened words,
effect mask14 (read/write/trap), one call-free frame, output index1. Four
export metadata records require 1312 bytes under the original profile.

The source and destination are separately owned stable contiguous byte views.
Each capture is at most4096 bytes. Destination exclusivity and source/destination
non-overlap are preconditions; arbitrary C pointers, aliases, faults, concurrent
or device mutation are outside this bounded interface. The Python controls
also reject aliased view roots before interpretation.

Admission order is explicit:

1. Check destination cap4096, then source cap4096.
2. Normalize both full raw u64 carriers to unsigned-int low32.
3. If normalized nbits is zero, return0 without any load or store; shift is
   ignored after the caps. Both complete roots remain unchanged.
4. Require nonzero nbits<=32768 before any subtract-one rounding.
5. Require the complete E-byte destination extent, then complete source extent.
6. Let lim=ceil(nbits/W) and off=floor(shift/W). Require off<=lim before any
   load/store. Otherwise return encoded EINVAL18446744073709551594 and leave
   both complete roots unchanged.
7. Compute the selected generic result, write exactly E destination bytes,
   preserve every later destination byte and both guards, and preserve all
   source bytes and both source guards.

The off check is an additional safety admission, not a claimed Linux guarantee.
For off>lim the original generic C memset can address before or beyond its
logical destination. These values are rejected; no Linux result is invented.
For off==lim the copying loop is empty and exactly lim words are zeroed. The
left loop boundary uses the fixed two's-complement unsigned-to-int -1 convention.
All shift values from lim*W through lim*W+W-1 are admitted and produce zero
complete words. The following whole-word offset is refused. Zero count with a
large shift is a deliberate no-access wrapper rule after caps, and does not
claim equivalence to unsafe zero-sized generic calls.

For W=32 and nbits=1 with full four-byte source/destination, shift32 and shift63
succeed with four zero bytes, while shift64 fails unchanged. Short extents are
still rejected before the shift gate. Left shift>=nbits is not generally zero
until shift reaches the padded full-word bit extent; right shift>=nbits is zero.

## Implementation and independent models

HIA has4 functions,62 blocks,352 instructions. Its left loop carries from the
previous source byte while walking upward. Its right loop masks the final
valid source byte, carries downward, then clears the destination's remaining
complete-word bytes. Every accepted checked shift count is0..8; fixed word
rounding uses2/3/5/6. There is no allocation, import, internal call or compiler
change.

The reference uses one arbitrary-width integer, independently of the byte
carry loop. Property tests independently select each output bit from its
source bit, and test composition on exact-word bitmaps. Complete-root observers
check both original/after allocations, all readonly bytes, all output bytes
and guards, exact event types and ordering, and exact IR/block costs. The new
raw_shift field is validated as an exact integer, including JSON bool/float
adversaries. Shared native observers and GuardedRoot are not changed.

Let N=E and C be copied source bytes. Left C=N-floor(shift/8) when shift<8N;
right C=ceil(nbits/8)-floor(shift/8) when shift<nbits. Other admitted nonzero
cases fill the extent with zeros.

| Path | Instructions | Blocks | Loads / stores |
| --- | --- | --- | --- |
| Empty | 16 | 4 | 0 / 0 |
| Left copy | 56+11C+4(N-C) | N+10 | C / N |
| Right copy | 71+12C+4(N-C) | N+12 | C / N |
| Left all-zero | 47+4N | N+10 | 0 / N |
| Right all-zero | 45+4N | N+10 | 0 / N |

Maximum left costs are45112 instructions/4106 blocks; maximum right costs
are49223/4108. Existing fuel65536 and block fuel8192 remain unchanged, as do
the65536-byte/1024-line parser bounds and16-instruction/32-block local bounds.
These are static formulas, not measured execution. Budget refusals deliberately
stop before access; ordinary qualification must later measure the original
suite counters and all original streams without rewriting them.

## Frozen tests, source census and provenance

The52-file source closure consists of9 live component files,9 complete inverse
proofs and34 pinned data files:23 Linux originals,1 unchanged Disjoint toolchain
lock,9 complete parent files and1 literal fixture. It creates51 new paths and
retains the existing toolchain lock. No existing source file is overwritten.
The immediate core parent is the frozen complement52 candidate; its qualification
is not inherited. All22 inherited utility function bodies and the complete
typed interpreter run function are byte-for-byte preserved. Component-specific
signatures, parsing profile, collector, observer, tests, ABI, lock and docs
have explicit complete positional forward/reverse proofs.

The20 source controls plan6752 original corpus rows (1688 per export),128
literal vectors across8 offsets=1024 golden rows,10456 property rows,96
numerically distinguishable scoped mutants,48 parser refusals, and256
Python/observer/pin/fuel refusal rows. The original two raw scalar words and
all complete source/destination bytes are retained. Planned counters are149
parses,18348 calls,18336 returns and0 internal calls;12 controlled nonreturns
are4 instruction-fuel,4 block-fuel and4 checked-shift refusals. Eight strict
observer baselines are real planned interpreter calls outside emitted ordinary
rows. These are static counts until root executes the isolated source stage.

The original six stream names remain corpus, goldens, properties, mutants,
parser-refusals and python-observer-pin-refusals. Complete before/after
52-source snapshots and actual module/read audit data belong to later execution
evidence. Tests never compile or load native code. Pure source reproduction
requires the exact52 files in an isolated source tree and the future root-reviewed
PREP/SOURCE request; this document does not authorize starting any process.

This bounded leaf does not complete the Linux bitmap subsystem, cpumask,
allocator, kernel boot, default runtime adoption, guest execution or privileged
integration. Existing global obligations and statuses are unchanged.
