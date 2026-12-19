# Fresh rolling-clock sample for the existing TCP retransmission state machine

This independent HIA candidate joins the existing rolling-clock sampler to the existing TCP retransmission entry logic. It first checks the owner/output/timer shapes and command operation, samples the clock once, and passes a normal epoch directly to rt_main. It does not write a fresh epoch into the old timer command field.

The candidate is src/net_tcp6_retransmit_clock_sample.hepta.in, Git dbaac9aaafb69b2f6b06f4d30735315eb20a5112, 70,385 bytes. The new public function is native_tcp6_retransmit_clock_sample(readbuf,mutbuf,mutbuf)->u64, in owner/output/timer order. This package contains source and finite text relationships only. There is no new compilation, object, machine-ABI observation or device invocation.

## Existing consumer and exact inheritance

The complete saved tests/fixtures/tcp6_retransmit_observer.inc.S contains rt_call: the old assembly obtains a clock sample, puts command data into the timer, then calls the TCP entry. Its clock_sample dependency is in tests/fixtures/net_pit_clock_observer.inc.S. These files establish a real existing consumer boundary. Neither fixture was edited or run.

All 18 functions from c10243ef213b11859d370be0f95cc8927dc3fe6b are present byte-for-byte. The new export calls rt_main directly; the old tcp6_retransmit entry remains private and uncalled from the new export. Exactly five whole functions from rolling parent fd62a29499723da488ab0cb7093c48f5b6021810 are appended: clock_status, clock_admit, f13, irq_load and irq_store. Their entire call closure is present. The other 23 clock-parent functions remain outside this candidate, including initialization and IRQ progression.

source-derivation.json gives complete function offsets/identities, the new entry text, the exact construction formula and the eight ordered revision spans. The entire original TCP source can be reconstructed from its preserved prefix and all 18 bodies. Only the five selected clock bodies can be recovered from this candidate; omitted clock bodies remain in the fixed full parent.

## Public contract

| Input or result | Exact source rule |
|---|---|
| owner | readbuf, exactly 640 bytes |
| output | mutbuf, at least 586 bytes |
| timer | mutbuf, exactly 160 bytes |
| Operation | LE u64 in timer[0:8], value 1, 2 or 3 |
| Bad shape or operation | UINT64_MAX before any clock sample |
| Clock busy | 18446744073709551600, returned unchanged |
| Clock normal bad/stopped/exhausted | UINT64_MAX, returned unchanged |
| Normal sample | rt_main(owner,timer,output,operation,E); original u32 result zero-extended to u64 |

The new entry does not synthesize or clear the submission ticket at timer[16:32]. It does not materialize E in timer[8:16]. Original TCP state, generation, connection, operation, RTO, ticket and monotonic-epoch checks and original timer updates remain unchanged. A value below the clock error floor is not a promise that TCP will accept the owner/timer state. Original TCP BAD 4294967295 remains distinct from the full-width clock/preflight UINT64_MAX.

The inherited clock requires L <= 2^64-18 and active E < L, hence a normal E <= 2^64-19. It is below the existing error floor 2^64-16. Every possible original u32 TCP result is also below that floor. All constants in the finite source checker are read as exact decimal BigInts where wide integers matter.

## Corrected public ABI and existing compiler implementation

The unpublished first candidate 4044f69d51082e9ec96a1403e619357268b37ec7 had three views plus a public clock address: seven parameter words. Existing view_signature rejects more than six words. Its kernel-tlb header also selected scalar-only export validation. The scalar kernel wrapper does have a stack argument path for scalar argument index >= 6; that does not supply a view ABI.

Revision 02 removes the public address and its phi propagation and puts const 5373952 immediately before f13. This is the only address accepted by the unchanged clock_admit. It also selects the already implemented kernel-buf profile, rather than assuming that a header change alone supplies support.

abi-lowering-basis.json binds the complete ordinary view helpers, kernel-buffer FLAG208 admission/export hooks, kernel-segments operation inheritance, contract 7 and current compiler source. The four reused view helper bodies exactly match their identities in the existing profile document. The current compiler source 1a9dcc7c32751dceb88344bd636a9848cab8d1bc is 622,180 bytes and matches the source SHA in experiment 7a97517069d16d54207a5f56aa2e3366e8f3f5bd.

This source implementation admits the intended three views/six words, scalar u64 result, effect mask 62, no imports, no allocation and normal return convention. The corresponding intended registers are owner address/length in RDI/RSI, output address/length in RDX/RCX, timer address/length in R8/R9, with the u64 result in RAX. No new emitted wrapper or object has been observed. Historical compiler qualification is not new qualification of this candidate, and no overlay/bootstrap/compiler was executed.

## Clock effects and physical premises

A normal f13 sample does not advance epoch[16]. It increments the successful-read counter[40] and stores the last sample[48]. Busy increments counter[96]. Both counters must be below 1,048,576 before admission. PIC command writes and PIT read-back commands may precede busy or bad returns. A subsequent TCP rejection may therefore follow clock/device effects; the whole call is not an error-atomic or zero-side-effect transaction.

The source retains the exact address 0x520000, the complete 114,816-byte clock reservation, IF-clear and sole-BSP requirements, phase/PIC/PIT checks, and the original two-32-bit MMIO transport of every u64 header cell. The atomic effect declaration does not turn those two operations into an atomic memory snapshot.

The ABI requires normally accessible views, stable owner input, exclusive pairwise-disjoint output/timer storage, and physical separation of the complete clock reservation from those views, code, stacks and control storage. Alternate mappings and asynchronous AP/NMI/DMA interference must not violate these conditions. IF-clear alone is insufficient to establish every premise. Normal completion of device accesses and unchanged helper calls is assumed.

Epoch progression still needs the original initialization/IRQ path. At E == L the terminal phase is 3 and f13 does not report that final value as a normal sample. Deadline observation therefore requires strict external headroom: actual_origin <= latest_origin and T(actual_rto) <= T(configured_rto), with actual_origin + T(actual_rto) < L and no overflow. T compares normalized epoch thresholds; arbitrary raw RTO ordering is not sufficient. The separate deadline initializer is not called or reset here. There is no automatic retry, sleep, IRQ setup or NIC submission.

## Finite source observation and retained history

The frozen new source-text-revision-02.mjs was invoked once as a pure V8 text inspection. It neither interprets HIA nor imports old project code. The complete result eb98937271d88ee0b3003669daa4a5d4c9187bc6 was immediately stored and read back in full.

It records 9,546 checks: 24 functions, 136 blocks, 1,362 textual operations, 204 typed private calls, 157 edges and 430 phi arguments. The new entry has six blocks, 26 operations, three calls, six edges and 42 function-wide SSA definitions. All 23 inherited complete bodies, all eight forward/inverse source spans, call declaration/effect inclusions and typed phi edges match. These are source relationships, not hardware semantics or an HIA execution campaign.

The first candidate remains under history/sample-01.hepta.in. Its earlier 96,554-byte text-result JSON was lost when the functions runtime replaced its in-memory stores before Git publication. Only previously returned counts and the complete source survive; the original result is explicitly incomplete custody and has not been recreated or rerun. history/authoring-record.json also records a separate inline packaging-variable error before any Git mutation and the runtime replacement message. Neither incident invoked HIA or hardware.

Default fixtures, production routes and all stopped owner/loading/native/guest paths remain unchanged. A later caller must separately select this export and inspect the full u64 result. Current source completion does not establish compiler output, physical authority, real clock liveness, NIC submission, or any whole-system gate.
