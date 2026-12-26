# Owner-selected IRQ eligibility data boundary

This isolated candidate adds `native_task_owner_irq_eligibility_v1`. It consumes three readonly views: the frozen 464-byte owner binding B, the complete 304-byte selected request Q, and a captured 160-byte raw IRQ frame. The ABI uses six physical argument words and returns a **u32 data status**. Status zero is not a physical frame pointer and must never be returned as the IRQ callback's selected-frame value.

The fixed baseline is main242 `b47e6b0c0298b6b1b4352585f75faf7075ac6df5`. The owner-plan body `6f56daa113db592d98b91c9c7f231cd2f74d6fdb` is a frozen immutable candidate, not a canonical file in that historical tree. The default runtime, owner plan, gate, constructor, VM and their existing drivers remain unchanged.

## Existing code and the missing connection

The actual IRQ ABI is `633054e9fafea0ea6bc1c56e60c117e7200d4236`. Its 184-byte terminal source is `be4b7cc9600b47f117828ea18ace2f08344a1ea2`; the selected-return and underlying IRQ overlays are `5501d2d17a50982e2f356b3c807baa48e52829e2` and `461ddc30226afd08753f73498848dd21d21fb1d2`.

Those originals require a nonzero 16-byte-aligned selected physical frame with its complete 160-byte range below 2^47. Saved RIP and RSP are nonzero lower-canonical u64 values; saved RSP may be unaligned. Saved selectors are complete u64 values 67 and 59. Required RFLAGS are 0x202 and allowed RFLAGS are 0x250fd7. RF is allowed, not required; TF and DF are allowed.

The existing ordinary `x86_iret_user_admit.hepta` instead uses CS 51, additional address minima/alignment, a different flag mask and a stack-page disjointness condition. Its complete scalar helper is explicitly revised here with eight recorded edits. The existing raw-frame constructor operates on a different 176-byte syscall record. The privileged frame-content component checks a kernel-frame contract. None directly binds this owner-plan B, complete Q and captured raw frame.

## Data flow

B's **old** generation selects physical slot 1 when even and slot 0 when odd. The selected frame, stack top, cell and logical slot are derived from B's explicit mapping. There are no independent caller-supplied frame or top scalar parameters.

The new entry performs these steps in order:

1. Check the exact three view lengths before any byte load.
2. Check B's header, expected/observed generation and nonzero epoch; require a consumable nonwrapping successor.
3. Reuse the complete original owner cell/window geometry and slot-state helper. Add the actual IRQ 16-byte alignment requirement to the selected frame.
4. Check Q's header and selected logical slot, then compare every one of Q's 304 bytes with B[160:464].
5. Compare every captured raw byte with Q[144:304].
6. Apply the actual IRQ saved RIP/RSP/CS/SS/RFLAGS predicate and return the data status.

All three views may alias as readonly views. For example Q can be B[160:464] and raw can be B[304:464]. This does not provide physical provenance. No store, loan, native pointer dereference or physical ownership operation exists in this source.

The full owner-window geometry remains bounded by the existing 1-GiB contract, which already implies the IRQ lower-canonical physical range. The new bridge does not relax that prior domain.

## Composition and physical duties

The same stable aggregate/B/Q must previously pass the separate frozen owner-plan and selected gate. The bridge does not revalidate the 1960-byte logical aggregate or reconstruct accounting history. Synthetic coherent boundary inputs are not claims that this prior qualification occurred.

The real owner must capture raw160 from precisely the derived physical frame and associate that capture with the selected cell, slot, stack top, old generation and namespace epoch. It must keep the binding, Q and physical frame stable until consumption. A plain buffer, equality result or receipt cannot prove these facts.

Actual execution order remains old-generation selector, load/cache the selected cell's frame, physical park/take, then owner publication. The planned next generation is not used to select this handoff. The actual IRQ terminal rechecks frame geometry, live IF=0/CS=24/SS=0 and saved fields after the callback and before changing RSP. It also relies on real CR3/TSS/GS transitions, mappings, stack lifetime, exclusivity and NMI/SMP assumptions. Quiescence and reclamation remain independent physical preconditions.

This candidate implements none of that physical/default-runtime integration. It is a data-level connection that makes the remaining owner capture and sequencing obligations precise.

## Finite evidence and bounds

The candidate retains all 71 original owner-plan successes. Of these, 68 satisfy IRQ16 alignment; the data-only plan frames 1032200, 1048408 and 8 are rejected by the new IRQ geometry guard. The original plan fixtures and their accepted outcomes are unchanged.

The new finite fixture contains 782 complete cases. It includes all 304 independent B/Q byte mismatches, all 160 raw/Q byte mismatches, wide generation/epoch/selector values, exact end and overlap geometry, all 64 flag-bit positions, GPR values across the full u64 range, guard-preserving readonly aliases and refusal precedence. Expected outcomes are reference-data calculations, not HIA or VM executions.

The source has seven functions, 49 blocks and 452 static IR lines; its maximum block has 53 instructions and its maximum physical parameter count is six. The complete conservative per-call bound is 8160 instructions, 1020 blocks and 1304 byte loads, with zero stores and three active frames. These are independent upper bounds obtained from actual source blocks and finite loop limits. The original limits 65536 instructions, 8192 blocks, four frames, 16 parameter words, 64 block lines and 131072 source bytes are unchanged.

The new bridge leaves one ordinary caller frame available. The frozen owner-plan and gate each require four active frames and must remain separate entrypoints; no wrapper plus nested plan/gate is admitted.

## Actual SOURCE validation

Checkpoint 244 publishes the HIA component, isolated SOURCE driver and independent data reader. The first SOURCE job ran once and exited with code 0. All three tests passed. All 782 calls returned normally and passed the observer: 162 data-eligible inputs and 620 ordinary refusals. Twenty-two altered observer records were rejected.

The actual run parsed the source once, with 4,424,009 instructions, 490,630 blocks, 35,692 internal calls and 696,550 byte loads. Stores and loans were zero throughout. The original VM and its limits are unchanged.

Root checked the complete original report against five staged inputs and exact file versions, all 782 summaries, four original auxiliary files and two original raw metadata replies: 822 report checks. Complete captures also retain thirteen process files; 24 process checks bind the one-time request, launch, nonce, stdin, exit witness and complete output. The original report is 290,616 bytes.

The raw observations are 35,426,283 bytes and the checks are 267,310 bytes, each with 782 rows. Independent complete raw-data review passed at checkpoint 246: all 35,693,593 raw bytes and 1,564 rows were consumed once, with 1,340 checks. Root subsequently passed 775 finite receipt checks, restoring all 14 original callback requests and complete responses without repeating the raw replay. Its reader has passed 12,760 static and generic-data checks. Separate author and independent reviews passed for the HIA component (3,247 and 10,234 checks) and driver (8,898 and 23,651 checks).

See [SOURCE qualification](../compatibility/native-task-owner-irq-eligibility-v1-source-qualification.json), [checkpoint result](../validation/task-owner-irq-eligibility-v1/checkpoint-244/root-result.json) and [replay map](../validation/task-owner-irq-eligibility-v1/checkpoint-244/row-map.json). These results qualify the data predicate and ordinary SOURCE behavior. Same-transaction owner capture, physical stability, live IRQ return and default-runtime integration remain open.

## Complete raw review at checkpoint 246

The original observations and checks were archived once and captured in 62 pages across 12 created binary parts (4,013,024 gzip bytes). The observations whole identity is computed over eleven parts; checks occupies one actual created part. All public capture bodies and exact binary paths are recorded in the checkpoint row map.

The independent reader consumed the complete two streams and reproduced all 782 SOURCE outcomes and counters: 162 eligible and 620 refused, with zero stores and loans. The finite root acceptance preserves the earlier 289 checks and adds 486 checks for every complete original callback request/response, including 11,078,022 response bytes and 28 complete body copies. Later evidence-acquisition GETs are distinct from the original 14 callback GETs. SOURCE, archive and raw replay were not restarted.

The remaining implementation work is physical registration, cooperating owner mutation, stable capture/plan/gate/IRQ state through terminal return, and default integration. See [checkpoint 246 replay material](../validation/x86-owner-registration-lease-v1/checkpoint-246/REPLAY.md).
