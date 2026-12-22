# Paired private domain bootstrap

The new `native_default_task_pair_domain_bootstrap_v1` entry validates one complete
original `HKDPAIR1` pair, then initializes its two disjoint private domain bundles
with the complete released single-domain v2 coordinator. It preserves the original
pair, PMM, owner, paging and VM provider objects. The three public arguments remain
ordinary checked views; they consume six machine argument words.

The final eight-object native graph requires **64,624 bytes** under the unchanged
`3 * (measured_bytes + 8) + 4096` rule and fixed 65,536-byte reservation. Its maximum
decoded call chain is 20,168 bytes. The 912-byte remaining policy margin belongs to
this ordinary component. A kernel image must separately bind its actual call
prefix, physical symbols, complete text and guest observations.

## Public roots and initialization order

| Root | Exact bytes | Access |
| --- | ---: | --- |
| Original boot receipt | 16,384 | Read only |
| Complete paired-domain record | 49,408 | Read only |
| Private arena | 389,120 | Read/write |

Admission checks all three lengths, the request and its original boot extent,
then every arena byte after the 64-byte request. Shape/request failures return
full-u64 `-22`; a nonzero fresh-arena byte returns `-16`. These early refusals leave
all roots unchanged. No requested length exceeds the caller's backed allocation
in the ordinary host campaign.

Successful admission writes the two configurations and the outer receipt, calls
the original complete pair validator, initializes slot zero, then initializes
slot one. Each provider's full-u64 result is retained. A failed provider stops
the sequence and preserves its documented private effects; later provider result
words remain `-115`. There is no rollback or implicit clearing. After both
initializers succeed, final result zero is written before phase `4` (`both_ready`).

The entry uses constant disjoint loans at each provider call. Every derived view
ends before the next receipt update or branch. Its compact profile retains the
original literal sibling-range proof and parent-loan exclusion rules.

## Arena layout

All intervals below are byte offsets relative to the private arena.

| Region | Start | Bytes | End |
| --- | ---: | ---: | ---: |
| Request | 0 | 64 | 64 |
| Outer receipt | 64 | 128 | 192 |
| Slot-zero configuration | 192 | 64 | 256 |
| Slot-one configuration | 256 | 64 | 320 |
| Preserved zero padding | 320 | 3,776 | 4,096 |
| Original pair-validator work | 4,096 | 53,504 | 57,600 |
| Preserved zero padding | 57,600 | 3,840 | 61,440 |
| Complete slot-zero bundle | 61,440 | 163,840 | 225,280 |
| Complete slot-one bundle | 225,280 | 163,840 | 389,120 |

The request contains eight u64 words: version `1`, resident first address,
resident end address, arena base, arena bytes, and three zero words. The first
address is `0x100000`; the end is page aligned, greater than the first and at most
`0x5df000`. Arena base is page aligned and the complete 95-page arena lies inside
that extent without arithmetic wrap. First/end must equal the original boot
receipt words at offsets 16/24. These numeric fields describe the required
placement; the actual backing and unique initialization authority belong to the
boot caller. The caller supplies an exclusive writable arena disjoint from both
read-only roots throughout the call.

Each complete 163,840-byte bundle preserves the single-domain v2 layout and the
byte-identical `DBBOOT01` receipt. It includes context, the original immutable
domain copy, six paging tables and their receipt, copy workspace and guard. The
VFS tail is still fresh zero storage and requires its own initializer before a
VFS consumer can use it. The new `HKDDOM01` contexts require their matching
consumers; legacy `HKUSR001` remains unchanged.

## Outer receipt

`DPBOOT01`, version `1`, occupies 128 bytes.

| Offset | Value |
| ---: | --- |
| 0 | Magic |
| 8 | Version |
| 16 | Complete arena bytes |
| 24 | Phase |
| 32 | Actual complete pair-validation result |
| 40 | Actual left-domain result |
| 48 | Actual right-domain result |
| 56 | Final result |
| 64 | Resident end |
| 72 | Arena base |
| 80 | Left bundle base |
| 88 | Right bundle base |
| 96 | Pair bytes |
| 104 | Boot bytes |
| 112 | Validator work bytes |
| 120 | Zero |

Phases are `1` validating, `2` pair validated, `3` left ready, `4` both ready and
`5` failed. Provider and final result words start at full-u64 `-115`. The outer
magic is written after the remaining initial receipt fields. Provider status
and final status precede their corresponding progress/failure publication.

## Complete native graph and compact provenance

The graph contains eight whole objects, 26 ABI records, 14 external `rel32`
sites and 14 exports: the new outer object; complete single-domain v2, VM state,
paging and owner v2 objects; original paired-pool caller; and both original PMM
providers. Every linked text byte, export, metadata section and declared patch
is rebound. Alignment gaps admit only exact canonical NOP encodings, including
the ten-byte CS-prefixed NOP solely at a proven inter-object gap. No CS-prefixed
payload instruction receives that allowance.

Only the new outer source selects `hepta.hia.program.compact.v1`. Its exact
released compiler is 867,375 bytes with SHA-256
`cb51f78aa2ca0de5da8a413052610da94ba8a16c454991aaf6415c56657b2f1f`.
The original release's strict validator was reread from its frozen 53-file
source root on the operator host. The local build also binds the exact released
binary, full frozen report, source-map digest and qualification summary to the
unchanged released lock. This local record check does not replay the remote raw
compiler campaign, and historical compiler/subject calls are not added.

The current build executes six native subject compilations with empty `PATH`:
two compact outer compilations, two original paired-caller compilations and two
unexecuted disjoint-profile comparison compilations. Each pair produces identical
whole objects. The comparison independently decodes all 14 private functions,
public wrapper, call argument/result addresses and complete metadata. Private
frames shrink by exactly 496 bytes and the public wrapper by 48 bytes. Complete
loaded-graph measurement establishes the 64,624-byte result; the frame comparison
alone is not a kernel stack result. One unchanged native 24-object gate admits
the complete eight-object graph. That admission also compiles the frozen gate
once: total new compiler processes are seven, while actual gate execution is
one and remains separate from component calls.

The retained diagnostic revisions record the original over-budget compositions,
the inter-object NOP decoding correction, and the exact source/ABI/compiler
outputs at each attempt. They receive no component execution credit.

## Ordinary behavior campaign

The campaign is defined in
`tests/default_task_pair_domain_bootstrap_v1_cases.py` and uses the independent
byte models for original pair admission and single-domain v1 semantics. The
already qualified v2 preserves those complete v1 outputs. Every ordinary call
retains all three complete backing allocations, their 16-byte owned tails and
64-byte guards on both ends. Reused lifetimes keep actual allocation addresses
and exact preceding outputs; declared fixture edits are applied only after
matching the prior bytes. Loaded native text is reread before and after execution.

The completed run returned from **822 actual calls**: 16 accepted and 806 refused.
It retained 802 allocation lifetimes and 20 calls on preceding live state. Full
before/after comparison covered 747,954,240 payload bytes and 631,296 guard bytes.
The command exited zero after its complete saved replay and native revalidation.

| Corpus category | Actual calls |
| --- | ---: |
| Initial, repeated and configuration-before-busy histories | 24 |
| Full-width request mutations | 56 |
| Whole-arena freshness | 218 |
| Complete pair validation | 472 |
| Failed-state histories | 4 |
| Original boot and freshness | 20 |
| Fully backed shape refusals | 18 |
| Refusal precedence | 3 |
| Boundary placement | 7 |

The full-u64 return distribution was zero: 16, `-22`: 101, `-16`: 231,
`-11`: 22 and `-5`: 452. The completed run and saved replay are recorded in the
accompanying validation delivery.
Internal provider counts are source/model attribution; the host harness records
the actual outer entry and full outputs without inventing an import trace.

## Reproduction

`tools/default_task_pair_domain_bootstrap_v1.mk` exposes source, native, host and
saved-verification targets. Supply the complete qualified single-domain v2 native
report, exact original PMM objects plus their transport manifest, and the released
compact binary/report. Each output directory is new; existing runs are retained.

```sh
make -f tools/default_task_pair_domain_bootstrap_v1.mk \
  default-task-pair-domain-bootstrap-v1-source
```

The native builder and host verifier independently reread the full graph,
unchanged gate receipt, fixed stack policy, exact source closure, raw roots and
continuous histories. Saved verification adds no component, compiler or guest
executions.

This component initializes private metadata. Physical page access, ownership
grants, page-table activation and privileged operations remain zero here. Actual
paired boot placement, VFS initialization, matching consumers, mapping activation
and subsequent callback integration retain their separate acceptance gates.
Whole-Linux acceptance remains `HOLD`.
