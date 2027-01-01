# Proposed protected HPET sample-to-clock contract

Status: DESIGN_CONTRACT_ONLY. This document describes the smallest next
production interfaces; no bridge, clock owner, runtime hook or guest execution
is implemented or credited here. The qualified HPET and numerical conversion
components retain their existing frozen interfaces.

## Read-only evidence used

- HPET author: /home/qian-qi/heptakernel-fdf862-hpet-work/tools/author_x86_hpet_counter_v1.py
  SHA256 7caa4e631b00ffd291abdf7c18affced4471b5a114ef9b9e153c776c19ba1aef
- HPET ABI: /home/qian-qi/heptakernel-fdf862-hpet-work/compatibility/x86-hpet-counter-v1-abi.json
  SHA256 264245e38f0ba83d3227724bbfc21ec8109d3c95c045c12c418cc36ac5b1b3f1
- HPET HIA identity declared by that ABI:
  ee4d34d9c9e71fcec942180d6c61127e4cbcb6a12f0a53c9feafdfb6646c0869
- CPU ABI: /home/qian-qi/heptakernel-fdf862-cpu-intervals-source/compatibility/task-cpu-intervals-v1-abi.json
  SHA256 40bc1aea17f40e72e62b72b08c5e992a4184d325f0716a4437599d485733c479
- Numerical source: src/hpet_epoch_ns_values_v1.hepta
  SHA256 feae3576b891fa724a2da0c28c48fcecc9e9638348effcf846b005391d33cdf0

HPET initialize is a privileged four-u64 call; sample is a privileged
five-u64 call. Each returns a full u64 status. The numerical converter is
ordinary, takes read request40 plus mutable output32, and performs no MMIO.

## Exact field transport

All offsets below are byte offsets of full little-endian u64 words.

| HPET sample64 offset | Meaning | Numeric request40 destination |
| --- | --- | --- |
| 0 | cycles | 8 |
| 8 | period_fs | 24 |
| 16 | epoch_cycles | 16 |
| 24 | elapsed_cycles | Verify cycles minus epoch; do not substitute for cycles |
| 32 | successful sample_number | Observation sequencing only |
| 40 | provider owner equality handle | Compare with protected clock-domain binding |
| 48 | complete capability | Compare with protected clock-domain binding |
| 56 | enabled configuration | Compare with protected clock-domain binding |

Request offsets 0 and 32 are constants 1 and 0. No field is narrowed to
32 bits. The numerical result is [now_ns, remainder_fs, delta_cycles,
period_fs]. It is relative to the same original HPET epoch on every call.
The changing sample_number and provider owner handle are never used as a
clock incarnation.

## Proposed boot-owned clock-domain record

A minimal immutable-after-publication domain is 64 bytes:

| Offset | Field |
| --- | --- |
| 0 | magic bytes HIACLK01 |
| 8 | version, exactly 1 |
| 16 | nonzero clock_incarnation, issued by a controlled boot owner |
| 24 | bound HPET provider owner handle |
| 32 | period_fs |
| 40 | epoch_cycles |
| 48 | complete capability |
| 56 | enabled configuration |

The boot publisher must receive the incarnation from protected boot-owned
state, not from userspace, sample_number, a syscall argument or a caller's
claim of identity. It must demonstrate that no live CPU owner from an older
domain can carry a reused incarnation. For a first single-boot implementation,
one generation is published once into zero state; changing or reinitializing
that domain in place is disallowed. Reboot/restart reuse is safe only if every
old consumer and retained reference is invalidated by a demonstrated boot
lifecycle. A nonzero integer by itself does not establish that property.

Domain initialization is permitted only after successful HPET initialization
and a successful first sample under the supported execution context.
The publisher binds the sample's owner, period, epoch, capability and
configuration to that exact protected provider allocation and image transport.
It verifies period == capability >> 32, a supported 64-bit capability, a
nonzero hardware revision, and enabled configuration low bits equal to 1.
Magic is written last. Cross-object publication is not claimed atomic:
the boot phase must prevent any consumer from observing partially completed
initialization, and any failure prevents entry to user execution.

No ordinary helper authenticates a physical root by checking a numeric
handle. Authority comes from the eventual complete image binding, physical
ownership, page permissions, boot producer and serialized call path.

## Proposed ordinary bridge boundary

A possible six-word ordinary ABI uses three roots:

    domain64: readbuf, sample64: readbuf, workspace128: mutbuf -> u64

The workspace has request40 at [0,40), converter output32 at [40,72),
published clock value32 at [72,104), and untouched bytes [104,128).
The published value is [clock_incarnation, now_ns, remainder_fs, sample_number].
This is an interface proposal, not a newly implemented export.

Both input roots are always unchanged. Before staging a request, validate
all three exact lengths, the complete domain, and all sample bindings:
full owner/capability/configuration/period/epoch equality, sample_number > 0,
cycles >= epoch, and elapsed_cycles == cycles - epoch. Numeric conversion
then uses the existing complete ordinary object with disjoint subviews.
End those loans before publishing the final clock value.

The request/conversion area [0,72) is explicitly private scratch and may
change during an attempted conversion. The published clock value [72,104)
and untouched tail must remain unchanged on every refusal. If a future ABI
requires whole-workspace preservation too, it needs an additional staging
design; that stronger promise must not be inferred from this proposal.

Only a complete u64 zero from the existing converter authorizes publishing
the new clock value. Unknown or nonzero status is refusal. No Linux errno
or clock value is invented on failure.

## Required privileged transport and failure semantics

The image transports the actual protected provider state512, owner handle
and output64 to sample. Only full u64 zero permits passing that newly produced
sample to the ordinary bridge. A low32-zero value such as 2^32 must not pass
this guard. The bridge is ordinary and cannot import the privileged HPET
profile; the image transports between the separately qualified calls.

A failed HPET sample preserves its old sample buffer. Ignoring the status
would therefore silently reuse an earlier valid-looking time. A refused
numeric conversion likewise preserves its output. Both complete-status
guards are mandatory before CPU interval update.

HPET initialization can return 128 after enabling hardware while software
state remains uncommitted. That path, or a trap after the write boundary,
requires fail-stop; neither retry-as-if-uninitialized nor hardware rollback
is a valid contract. Counter reversal/wrap, exhausted sample count, changed
hardware binding and ns overflow cannot be repaired by publishing a new
incarnation behind existing CPU owners.

The same BSP runs with IF/DF clear, no nested NMI or concurrent writer, and
the exact bound CR3. State/output/domain/workspace allocations are resident,
exclusive and physically disjoint. Production needs the explicit supervisor
uncacheable HPET mapping at 0xfed00000 and new reserved software allocations;
the existing low-1-GiB mapping does not cover that MMIO address. No old
identity/98 padding is available for borrowing.

## CPU handoff and remaining production proof

The CPU init config64 is
[1, tid, tgid, task_incarnation, clock_incarnation, now_ns, 0, 0].
tid/tgid/task incarnation come from the real protected current identity.
The clock incarnation comes from the boot-owned domain and now_ns from
the newly accepted conversion. Initialization starts the CPU owner in
KERNEL phase at this actual timestamp.

Subsequent update64 is
[1, tid, task_incarnation, expected_revision, clock_incarnation, now_ns,
 target_phase, 0].
Revision and prior phase come from the protected CPU owner. The target
phase comes from a real validated boundary, never from a user argument.
The current identity and clock sample must be acquired in one serialized
boundary transaction. On validated exit, capture/retain trusted identity
before the existing process record is made inactive.

USER/KERNEL, their corresponding IRQ entry/return, real OFF_CPU scheduling
and validated exit must each have a truthful producer. Equal ns values are
legal and zero-delta updates still advance the CPU revision. Using absolute
floor timestamps conserves total integer elapsed time; do not accumulate
separately floored sample-to-sample periods or equate IRQ counts to CPU time.

Production must prove the entire composed object graph and transport,
not sum or inherit standalone proofs. HPET's standalone policy requirement
is 30160 bytes, this converter's is 13168, and CPU update's is 25888.
These individual numbers do not establish the existing boot, fault,
syscall or callback stack capacities for the new composition. The original
16-KiB fault stack is not a general-purpose place to call these chains.

Still required: boot-incarnation producer and domain implementation, exact
root/physical/UC mapping and allocator reservation, bridge source and native
qualification, complete combined stack/link proofs, actual mode hooks,
and real integrated guest observations. Publishing Linux times/getrusage
also retains its existing own/children, non-CPU counters and signed timeval
range requirements. This contract closes none of those execution claims.
