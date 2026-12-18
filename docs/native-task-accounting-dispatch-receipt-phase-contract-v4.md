# Dispatch receipt accounting protocol: exact phase contract, revision 4

Status: SOURCE-ONLY PROPOSAL FOR ROOT REVIEW. No HIA/reference-model/provider/compiler/decoder/DSO/native/guest/CI execution or Git write. Revisions2/3 remain unchanged. Revision4 corrects only the accepted transition bound from pinned terminal f32 -> f30; original source/runtime and the wrapper error precedence remain unchanged.

## 1. Exact roots and entries

All roots are fully allocated, live, mutually disjoint ordinary buffers under exclusive custody. Every entry has readbuf/mutbuf/mutbuf parameters, six SysV words, full-u64 return, and read/write/trap effects.

| Proposed symbol | Input bytes | Public bytes | Private bytes |
| --- | ---: | ---: | ---: |
| native_task_accounting_dispatch_receipt_init | 256 | 800 | 2216 |
| native_task_accounting_dispatch_receipt_capture | 224 | 800 | 2216 |
| native_task_accounting_dispatch_receipt_observe | 112 | 800 | 2216 |
| native_task_accounting_dispatch_receipt_account | 64 | 800 | 2216 |

Public800 = header[0,160) + retained245 request[160,320) + committed245 owner[320,800).
Private2216 = staged record[0,800) + unchanged245 scratch[800,2216).
Thus the provider owner view is work[320,800), with no extra800 offset. All work is private.

All subview offsets/lengths must be literal usize values. Account's simultaneous sibling views are work[160,320) read, work[320,800) mutable, and work[800,2216) mutable. End every loan before the full-u64 return gate or publication.

Notation: MAX=2^64-1; H[i] is header word i; R[i] retained request word i; O[i] committed owner word i. All are LE u64. Ordinals, sequences, event cursors, and packed generations never wrap. Original188 CPU/counter arithmetic is unchanged.

## 2. Exact canonical header

All-zero public800 is uninitialized and accepted only as constructor target. Initialized phases: IDLE=1, CAPTURED=2, PENDING=3, ACCOUNTED=4.

| Offset | Field | IDLE | CAPTURED | PENDING | ACCOUNTED |
| --- | --- | --- | --- | --- | --- |
| 0 | version | 1 | 1 | 1 | 1 |
| 8 | phase | 1 | 2 | 3 | 4 |
| 16 | protocol_epoch | fixed nonzero | same | same | same |
| 24 | scheduler_domain | fixed nonzero | same | same | same |
| 32 | scheduler_epoch | fixed nonzero | same | same | same |
| 40 | cpu_tag | fixed, equals O[3] | same | same | same |
| 48 | last_capture_ordinal | 0 | 1..MAX | 1..MAX | 1..MAX |
| 56 | captured_before_event_token | 0 | R[4]=O[10]<MAX | same | R[4]<MAX |
| 64 | accounted_event_token | 0 | 0 | 0 | H[7]+1 without overflow |
| 72 | receipt_before_owner_word | 0 | 0 | R[7] | R[7] |
| 80 | receipt_after_owner_word | 0 | 0 | R[15] | R[15] |
| 88 | decision_kind | 0 | 0 | 1 SWITCH / 2 STAY | same |
| 96 | raw_pre_EOI_scheduler_status | 0 | 0 | 0 SWITCH / 64 STAY | same |
| 104 | EOI_observed | 0 | 0 | e in {0,1} | e in {0,1} |
| 112 | raw_EOI_status | 0 | 0 | 0 if e=0; any u64 if e=1 | same |
| 120 | terminal_observed | 0 | 0 | exactly e | exactly e |
| 128 | terminal_status | 0 | 0 | formula below | same |
| 136 | accounted_end_stamp | 0 | 0 | 0 | R[13]=O[9], including0/MAX |
| 144 | scheduler_profile | 1 | 1 | 1 | 1 |
| 152 | scheduler_count | fixed2..32 | same | same | same |

IDLE requires all retained request160 bytes and header[48,144) zero, and O[10]=0. The first slice accepts no speculative future non-CPU state.

PENDING/ACCOUNTED: e=0 requires raw_EOI_status=terminal_status=0. For e=1, terminal_status equals raw scheduler status when raw_EOI_status=0, otherwise71. No independent terminal-observed input exists: header terminal_observed is derived exactly from validated EOI_observed.

Fresh capture clears every header word[64,144), including previous accounted_event_token/end_stamp and all receipt/EOI/terminal fields. There is no separate persistent last-accounted history in this header. The unchanged committed owner still retains its latest token O[10] and stamp O[9]. Exact replay clears nothing.

## 3. Local representation boundary

Initialized records require source245 LOCAL checks: O[0]=1; clock domain/epoch O[1]/O[2] nonzero; current member O[6] and class O[8] each0/1; unit O[11]=1; distinct fixed slots O[4]/O[5]; both leaves LIVE; nonoverflowing sum of their sequence words equals O[10]. Within O, leaf phases are at168/328 and sequences208/368.

Additionally both slots are below scheduler_count, (O[7]&31) equals the slot selected by O[6], and protocol CPU=O[3]. O[7] is the entire packed terminal owner word, not extracted generation.

Every retained R in CAPTURED/PENDING/ACCOUNTED requires:
- R[0]=R[19]=1; R[1]/R[2] nonzero and equal to owner clock labels; R[3]=O[3].
- R[8]/R[16] each0/1; R[13]>=R[5].
- R[6]/R[14] map to fixed slots, with section5 packed transition.
- R[9]/R[11] in1..2^31-1; R[10]/R[12] nonzero; R[17]=1.
- OLD leaf selected by R[6] has TID/task-inc/TGID/group-inc equal to R[11]/R[12]/R[9]/R[10].
- R[18]<MAX-1, preserving229 ADD's final-sequence reservation.

CAPTURED/PENDING also requires R[4]=H[7]=O[10]<MAX, R[5]=O[9], R[6]=current slot, R[7]=O[7], R[8]=O[8], and R[18]=old leaf sequence.

ACCOUNTED requires H[8]=H[7]+1=R[4]+1, O[10]==H[8], O[9]=H[17]=R[13], current slot=R[14], O[7]=R[15], O[8]=R[16], and OLD leaf sequence==R[18]+1. Guard R[4]<MAX and R[18]<MAX-1 before addition. These are strict equalities in this first slice. No existing entry can legally advance the owner while preserving ACCOUNTED. A future non-CPU extension must revise the version/contract and test its replay rules; it is not implicitly accepted here.

These are local protocol/outer-owner/retained-handle checks, not complete229 descriptor/config/leaf validation. Full229 validation occurs only through an actually reached unchanged245 provider. Earlier errors may precede never-reached embedded errors. Caller-supplied records are not authenticated by numerical validation.

## 4. Exact input layouts

Config256 is protocol config64 plus unchanged245 config192. Protocol words: version1, nonzero protocol_epoch, nonzero scheduler_domain, nonzero scheduler_epoch, cpu_tag, profile1, scheduler_count2..32, reserved0. CPU equals245 config CPU. Both245 slots are distinct and below count; current member/packed-owner low bits agree. Other reached245 initialization rules remain unchanged.

Capture224, receipt112, and query64 begin with the same envelope:

| Offset | Field | Meaning/domain |
| --- | --- | --- |
| 0 | version | exactly1 |
| 8 | expected_protocol_epoch | nonzero |
| 16 | expected_scheduler_domain | nonzero |
| 24 | expected_scheduler_epoch | nonzero |
| 32 | expected_cpu_tag | any u64 |
| 40 | ordinal_word | capture: expected PREVIOUS ordinal, including0/MAX; observe/account: retained ordinal>0 |
| 48 | expected_before_event_token | any u64; live or retained matching depends on branch |
| 56 | reserved | exactly0 |

Capture appends unchanged245 request160 at[64,224). Receipt appends six words at[64,112): before_owner_word, after_owner_word, raw_scheduler_status, EOI_observed, raw_EOI_status, terminal_status. Query contains only the envelope.

Zero epoch labels are INVALID; in-domain different labels are STALE. Every comparison uses all64 bits.

## 5. Decision encoding and packed32 consistency

Both accepted supplied decisions require before<MAX-31 (18446744073709551584). This is the unconditional pinned terminal f30 admission bound, reached by f32 before STAY or SWITCH. At or above the bound the wrapper transition is INVALID. Configuration and locally stored owner-word domains are not otherwise narrowed.
- SWITCH: raw status0, decision_kind1; different mapped slots; after exactly ((before & (MAX ^ 31))+32)|next_slot.
- STAY: raw status64, decision_kind2; identical mapped slot and identical full before/after word, subject to the same strict bound.

Before/after low5 bits must equal old/next slots. The separate existing three-task-owner step4/low2 format is not this profile. A low32-only status comparison is forbidden.

Observation before/after must equal R[7]/R[15]; the decision must agree with R's old/next slots. EOI_observed is0/1, with section2 raw/terminal consistency. Unsupported raw69/67/70/71 or any other raw value is INVALID. Such a refusal leaves CAPTURED unchanged. Final71 alone cannot establish a decision. These supplied values are not authentication of scheduling/EOI.

## 6. Exact transitions and overflow-safe replay

### initialize

Validate exact lengths and outer protocol/config domains, then require all800 target bytes zero. Nonzero target is CLOSED before any unvisited inner245/229 config error. Clear staged800, initialize header, and call245 init(config[64,256),work[320,800),work[800,2216)). End loans and compare full return to0. Nonzero propagates with public800 unchanged. Zero publishes bytes[8,800), then version[0,8) last; phase IDLE, request160 zero.

### capture

After common checks in section8, let last=H[6], prev=input.ordinal_word.

1. If last>0 and prev==last-1, compare input.expected_before_event_token to retained H[7] and all160 supplied request bytes to retained R. Exact match returns0 without provider or any public/private write; difference returns STALE.
2. Otherwise prev must equal last; if not, STALE.
3. Fresh capture permits only IDLE/ACCOUNTED. CAPTURED/PENDING is BUSY before ordinal exhaustion or fresh live-cursor checks.
4. Quiescent last==MAX is EXHAUSTED. Compute last+1 only after this gate. Never compute prev+1 for replay.
5. Require input.expected_before_event_token=O[10] and supplied R[4]=O[10], else STALE. Require the new request's slot/packed-word transition in section5, else INVALID. Remaining original245 request/domain/lifetime/sequence checks occur in the actual provider preflight.
6. Copy public800 to work[0,800). Call245 advance(input[64,224),work[320,800),work[800,2216)). End loans; propagate every complete-u64 nonzero with no public writes.
7. Zero: DISCARD prospective staged480 by restoring original committed480. Retain supplied request160; set ordinal=last+1 and captured_before_token=old O[10]; clear header[64,144); publish header/request with CAPTURED phase last. All committed owner480 bytes remain unchanged.

At lastMAX, prevMAX-1 can still replay exactly; prevMAX cannot create another capture. ACCOUNTED replay matches retained H[7]/R, whose before-token differs by1 from the committed O[10]. It must not require the old input token to equal the live post-token.

### observe

After common context checks, canonical IDLE returns INCOMPLETE because no retained ordinal exists. Otherwise compare ordinal and retained H[7], then check the incoming raw status is0/64, EOI flag is0/1, and EOI/terminal formula is consistent; violations are INVALID. Next validate that the incoming before/after words, their mapped low5-bit slots, and their raw decision satisfy the packed32 switch/stay rule by themselves; violations are INVALID. Only then compare that valid incoming before/after/raw core to the retained request's before/after/derived raw core; differences are STALE. This separates malformed observations from valid observations of another decision.

CAPTURED plus accepted receipt stores receipt metadata[72,136), then PENDING phase last. Owner480, request160, ordinal and before-token stay unchanged.

For PENDING/ACCOUNTED, same before/after/raw decision is required. An exact observation returns0 without writes. Stored EOI_observed0 to incoming1 updates only header104,112,120,128, preserving phase and every other byte. Incoming0 after stored1, or a different already-observed EOI value, is STALE with no writes. Observe never calls245 and never modifies work.

### account

After common context checks, canonical IDLE returns INCOMPLETE. Otherwise match retained ordinal/H[7]. CAPTURED is INCOMPLETE. ACCOUNTED exact replay returns0 without provider or writes, without requiring the query's captured before-token to equal the live post-token.

PENDING: copy public800 to work[0,800), then call245 advance(work[160,320),work[320,800),work[800,2216)). End all loans before full-u64 gating. Ordinary nonzero propagates; all public800 stays byte-identical and PENDING, private work may change. Zero publishes owner480, accounted_event_token=H[7]+1 and accounted_end_stamp=R[13], then ACCOUNTED phase last. Request, receipt metadata, capture ordinal and before-token remain unchanged.

No scheduler/EOI call or replay occurs. A zero replay means accepted, not a second accounting commit. New events are identified by the owner/leaf sequence transition, not by counting zero returns.

## 7. Exact write and refusal boundary

| Operation/path | Public800 | Private2216 |
| --- | --- | --- |
| Ordinary nonzero before staging | unchanged | unchanged |
| Reached245 ordinary nonzero | unchanged | may change |
| Exact replay | unchanged | unchanged |
| initialize0 | initialized; version last | may change |
| fresh capture0 | header/request; owner480 unchanged; phase last | may change |
| initial observe0 | receipt metadata/phase only | unchanged |
| EOI enrichment0 | only104,112,120,128 | unchanged |
| fresh account0 | owner480/accounted fields; phase last | may change |

EOI failure before accounting can be retained in PENDING only with a valid raw0/64 decision. EOI failure after accounting enriches ACCOUNTED metadata. Neither authorizes rollback, another scheduler call, or an old-token second accounting commit.

Last-store conventions are ordinary single-owner source order, not concurrent/crash/fault/exception atomicity. There is no reset/cancel/abort/import API. Unsupported or ambiguous outcomes keep CAPTURED and block a new capture; liveness is not proved.

## 8. Status and precedence

Full-u64 statuses:0 accepted; INVALID=-22; STALE=-11; CLOSED=-114; EXHAUSTED=-75; BUSY=-16; INCOMPLETE=-115. Every reached245 nonzero is propagated without narrowing/remapping.

Nonconstructor common order: exact lengths; envelope version/reserved/nonzero-label/ordinal domain; local initialized-record/phase canonical checks; immutable envelope context match; operation-specific ordinal/replay; operation-specific phase/cursor/capacity/receipt/profile; actual provider checks.

The appended capture request is not fully revalidated before replay comparison: a byte-different replay is STALE. Observe's receipt status/EOI consistency is checked after retained identity. Observe/account canonical IDLE is INCOMPLETE after context match, before comparison with its nonexistent retained ordinal. Fresh capture BUSY precedes MAX exhaustion; quiescent MAX exhaustion precedes live cursor mismatch; cursor mismatch precedes packed transition validation. Pending account does not claim complete inner validation before245. Combined-error data cases must preserve this ordering.

## 9. Event accounting and the unimplemented non-CPU extension

Source245 O[10] remains the nonoverflowing sum of both leaf sequences. Capture preflight increments only a discarded private owner. Successful account increments exactly one public leaf and public O[10] once. Capture ordinal is a separate nonwrapping receipt cursor. Equal stamps, including MAX to MAX, consume an event when capacity remains. CPU sums wrap exactly as188 specifies; stamps, identities, ordinals and sequences do not.

No current entry can mutate the committed owner between capture and account, or advance it while leaving ACCOUNTED metadata unchanged. Consequently IDLE token0 and ACCOUNTED exact post-token/selected-sequence equality are required, not >=. A manually advanced owner, even if numerically plausible, is INVALID in the first slice.

A future non-CPU entry would need a separately versioned/reviewed contract: only quiescent IDLE/ACCOUNTED, expected lifetime/last ordinal/live cursor,229 ADD with all three CPU deltas zero, staged embedded384 plus outer245 token+1 published together, and preserved clock/current slot/class/packed word/last CPU stamp. It must explicitly redesign the retained CPU receipt's canonical/replay conditions and test that extension. It cannot bypass this outer token or run in CAPTURED/PENDING. Current four-export code and current models must not pretend this extension exists.

Per-leaf I/O accumulates bytes before145 shifts by9. No new I/O source, syscall or actual scheduling/IRQ accounting is supplied. The mixed-producer objective remains OPEN.

## 10. Source pins and remaining implementation boundary

Scheduler source audit is fixed at owner commit85a59a2ed305ac4892dec702c8b128cc7aea81de/tree84179f92d5161ad57d3c732f2622cd6382979f94:

| Path | Bytes | SHA256 | Git blob |
| --- | ---: | --- | --- |
| src/x86_native_terminal_dispatch.hepta | 76994 | dd2b0fced36e2eacff9ca838793acec412c658d150ab54e616f39a8b40e5b4f4 | 3f2d12698793483d2d8065544e9dd895e0d000de |
| src/x86_native_three_task_owner.hepta | 4763 | 38872935d941ca25e0caf79cba0d565e5c6c26d964c40304dc652d82257c6839 | ceca2a787c5cca5fe289eab97fb20acdc4a3068d |
| src/x86_task_lifecycle.hepta | 14586 | fe1cc61dd7a4bf92f2b9bbdb3a53b7ba075b001552046895eafa0e0357aaabfd | c114a011362f346945d28af9047864da520dcacf |
| src/x86_two_task_preemption.hepta | 28327 | 1c90392dc872c42ff39b31a548127fd1c5e4635d457f5c1772809272f6e56852 | 7cdc0c5cc7e1cf2d89fe6884ee377486170be98b |

Unchanged245 HIA31395B: SHA25660b3636f552ec037be96c8c69a0b6f7230b25e407ba4c7c50438d14225eb2af1, blob3236e7c20ecb2c4921feb5dabcaa4bcb0b84260a. Exact ABI SHA256 f7c984d9cf0dc8b967d9a9b2c873cf82256d1bb6e4fb1654766997953497c246.

Actual terminal f0 accepts f32 raw0/64, then f33 acknowledgement0 retains that result and any nonzero acknowledgement becomes71. Future receipt capture must retain the actual raw decision before this collapse. The packed32 switch construction is in terminal f15. Before either decision f32 calls f30, which unconditionally requires prior<MAX-31 and returns65 if that check fails. Later owner reads and fixture ticks are not substitutes for that source boundary.

Only unchanged245 init/advance are planned imports, with three wrapper callsites: init, capture preflight, account. Actual new graph/records/exports/relocations/stack remain PENDING. Existing245 required56464/65536 does not prove the new caller fits; the65536 gate remains unchanged.

Open dependencies: matching scheduler plan and raw receipt emission, trusted clock/calibration, task/CPU/identity issuance, interval class/capture-point/IRQ-overhead policy, unresolved-outcome recovery, mixed non-CPU serialization, real kernel accounting and full Linux acceptance. No runtime/router/default/usercopy/exec/compiler-policy modification is included.

## 11. Source-only boundary cases to implement, not executed

- Switch raw0 with EOI nonzero/final71 before account; account first then EOI enrichment; stay64 plus EOI71.
- Final71 alone or raw69/67/70: retained CAPTURED, public800 unchanged; next fresh capture BUSY.
- Exact capture replay in CAPTURED/PENDING/ACCOUNTED; mismatching retained160 returns STALE.
- Account retry after a normal provider nonzero/private change; only a later full0 publishes800; no scheduler replay.
- EOI exact repeat, unseen-to-seen enrichment, regression and conflicting observed result.
- Full-u64 labels/statuses, including high32 nonzero/low32 zero; invalid epoch0 versus in-domain stale identity.
- lastordinalMAX with prevMAX-1 exact replay; prevMAX fresh EXHAUSTED; unresolvedMAX BUSY.
- Global event-tokenMAX, selected leaf MAX-1 reservation, packed transition boundary at threshold-1, threshold=MAX-31, and MAX: even same-slot STAY at threshold/MAX is INVALID; threshold-1 remains admissible.
- Equal/MAX stamps and wrapped CPU counters, while sequence/cursor/ordinal do not wrap.
- Same-root init/capture/observe/account/new-capture histories, showing stale old receipt after a new capture.
- Numeric tampering that advances ACCOUNTED owner/token or leaf sequence without a new capture is rejected by strict first-slice equality.
- Zero-size/wrong-length byte strings, if modeled, remain pure-data cases and do not authorize native nonordinary pointers or roots.

These cases are a proposed scope, not a model execution report. Independent data-reference text and HIA source require their own review before execution.



