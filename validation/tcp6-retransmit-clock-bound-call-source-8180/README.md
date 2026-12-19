# Bound TCP clock fixture call adapter

This packet adds `tests/fixtures/tcp6_retransmit_clock_bound_call.inc.S`: 2,254 bytes, with one 949-byte `rt_call_bound` function. It is NON-HIA fixture invocation glue for the existing HIA export `native_tcp6_retransmit_clock_sample_bound` (7f842d8bd64f84ef2818072d483f5806f4833c32). No default fixture, builder, owner source or stopped guest path selects it. No assembler, compiler, HIA interpreter, device, target or old/new test was invoked.

## Actual missing connection

The inventory was read at a47b435b099e7b2edd630fd9fb299d83008ba94c. Published context 76de9f02af5746c6e75f371fbf446c64e31d79fb adds the bound HIA package while retaining the old selected files. `inputs.json` pins 31 complete files and records the reviewed scope of large builders.

The old `rt_call` separately samples the clock, sleeps/retries busy, writes the epoch to timer offset 8, then calls ordinary-profile `native_tcp6_retransmit` and narrows RAX through EAX. Its three real callers are ACK after the owner call, POLL without RX, and TX_DONE after descriptor completion. `call-chain.json` records their exact old offsets, lines and instruction snippets.

The existing builder selects the ordinary core and old f0 export for the timer; clock/raw IRQ use the kernel/RF chain. Linux-peer selection inherits this arrangement. Old PIT initialization passes only state and 512. A symbol-name replacement alone cannot connect the new HIA source.

## Adapter interface and effects

The fixture supplies full-u64 RDI=operation and R15=output slot. Operations 1/2/3 mean TX_DONE/ACK/POLL. Slot must be 0..15 for every operation because all construct an output view. Invalid operation or slot returns UINT64_MAX before header access, pushes or HIA invocation.

Admitted calls write timer[0,8) and clear timer[16,32). TX_DONE then copies the global saved rt_submission pair into the ticket words. This is the pair captured by rt_send before real DMA publication; it must not be replaced with current timer state after ACK progress.

| HIA register | Value |
| --- | --- |
| RDI | tcp_state address |
| RSI | 640 |
| RDX | DMA + 0xa000 + 2048 * slot |
| RCX | 2048 |
| R8 | rt_timer address |
| R9 | 160 |

There is one CALL to the bound HIA export and no external clock sample, retry or sleep. The fixed HIA entry performs its own one f13 call after its shape/op guards. The adapter never writes timer[8,16) or directly writes the owned suffix. The HIA callee still has its declared effects.

All 64 bits of RAX survive the epilogue. A future caller must classify the full clock/local refusal word before any EAX truncation. Busy 2^64-16, UINT64_MAX, and zero-extended TCP refusal 4294967295 are distinct. Only a value within the u32 range may be interpreted as the old TCP status. ACK/TX_DONE retain their status-0 requirement; POLL retains no-output or its separately checked length semantics.

Header writes precede HIA guards. Later refusal is therefore not a whole-timer zero-write result. The preceding f13 may also change read/busy counters or PIC/PIT state. No whole-call zero-effect promise is made.

## Storage, stack and ownership

Only rt_call_bound and two uniquely prefixed local labels are defined. No rt_sleep or storage is copied. The future fixture must supply DMA=0x400000, tcp_state[640], rt_timer[160], and rt_submission[16].

The old timer/ticket symbols are local to the assembly translation unit. Same-TU inclusion can reuse them without duplicate definitions. Keeping the complete old include also retains old rt_call and its native_tcp6_retransmit and observation dependencies. Leaving that function uncalled does not remove those link references. A storage-only extraction or explicit export arrangement is a separate future selection. Include this new file only once.

Entry RSP=S must be 8 mod 16. Six preserved-register pushes plus 8 bytes of padding make RSP=S-56, aligned to 16 immediately before CALL. The callee return cell is [S-64,S-56). After normal return, ADD/POPs/RET do not touch RAX. This is source reasoning; new object ABI and the whole HIA stack bound remain unobserved.

All selected 2,048-byte output extents lie in [0x40a000,0x412000), within the old reservation ending at 0x414000. The last starts at 0x411800. This arithmetic proves neither mapping nor ownership. Saved ticket and timer must be physically disjoint because command words are zeroed before reading the ticket. Owner/timer/output/ticket, clock, code and transitive stack/control isolation, normal access, IF-clear/sole-BSP and stable repeated-read premises remain explicit in `abi.json`. The output slot must not be owned by concurrent DMA.

Sampling does not advance the epoch. IRQ progress and both 1,048,576 read/busy limits remain independent conditions.

## Precise remaining work

1. Select this include and storage once in a new fixture, and change all three call sites to full-u64 classification. This packet changes no existing caller.
2. Select rolling fd62 and pass explicit f10(state,capacity,L). Capacity is 1..512, L is 1..18446744073709551598, magic is 0x50495452, and L is stored at +104. Terminal E==L cannot be read as a normal active epoch.
3. Build the named bound export with a kernel-buf-capable compiler; separately retain an appropriate kernel-tlb/RF chain for rolling clock and raw IRQ objects. The kernel-buf profile does not admit all old kernel-tlb/raw-entry subjects. Fresh objects, mixed link, exact wrapper and stack/layout evidence remain required.
4. Maintain a new observation contract. This glue emits no old rt_record/E7 telemetry and does not increment rt_calls. The original oracle consumes timer[8]; rolling readers must distinguish retained slots from global epochs. Old full-fixture inheritance and literal-22 mutation cannot be skipped or silently repointed.
5. Keep new runtime authorization separate. No device/guest/owner-loading path is activated, and old runtime qualifications are not transferred.

For deadline D=A+T, normal observability requires strict D<L. The bound HIA source guards exact new arm/renewal transitions against stable L. This glue does not choose L, invent a latest-origin bound, repair an existing phase1 deadline, or guarantee future interrupts.

## Source evidence

`source-derivation.json` retains both complete routine texts, one reversible body replacement in a virtual old observer, the actual independent-file construction, and four unchanged fragments totaling 531 bytes. The direct text inventory has 41 instruction lines and one CALL. These are saved-source relations, not machine execution or assembler validation. No reusable checker/test is added.

A metadata-print TypeError occurred after a successful read-only tree retrieval; it is retained in the derivation. It did not evaluate project code or dispatch an assembler/target; the stored tree was used without another retrieval. Final leaves are immutable Git blobs with complete readback. ROOT alone publishes refs.
