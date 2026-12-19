# TCP retransmission clock with rolling diagnostics

The independent candidate `src/net_tcp6_retransmit_clock_rolling.hepta.in` separates the number of retained diagnostic records from the lifetime of its global epoch counter. It derives from the complete fixed `159cbf64` TCP/PIT provider. Four functions change; twenty-four complete functions and the module header/export list remain byte-for-byte identical. The original provider, default source selection, fixtures, workers and tests remain unchanged.

## Concrete caller gap

The existing transport calls `native_pit_prepare(state,512)`, then obtains scalar timestamps through `clock_sample -> f13` before `rt_call` passes them to the HIA TCP timer. In the old clock, active state requires `E < quota <= 512`. Two successful reads therefore differ by at most 511 epochs. The existing TCP timer requires 649 and 1,215 epoch increments for its 32- and 60-second conservative thresholds. Those deltas lie outside that old clock lifetime.

This is a source-domain mismatch. No new packet, device, native or guest observation was performed to demonstrate it. The new candidate removes record capacity from that lifetime bound while retaining the clock's other finite refusal conditions.

## Explicit new ABI

Preparation is now `f10(state:u64,record_capacity:u64,epoch_limit:u64)->u64`. Capacity remains 1 through 512. The independent limit is 1 through 18,446,744,073,709,551,598, or UINT64_MAX minus 17. The state remains at 0x520000 and owns the complete original 114,816-byte reservation, including the unused tail when a smaller capacity is chosen.

Header offset 32 stores record capacity. Previously reserved offset 104 stores the epoch limit; bytes 112 through 127 remain zero. The new exact u64 magic is decimal 1,346,982,994, hexadecimal 0x50495452, encoded as the eight little-endian bytes `52 54 49 50 00 00 00 00`. The old magic is rejected by the candidate, and the new magic is rejected by the old provider.

The third parameter travels unchanged through the entire preparation phi chain, including the zero-header loop. Its range and the capacity range are checked before the first port I/O. The limit is stored before the new magic is published. The original RFLAGS read, masked-PIC requirement, zero-header admission, rearm logic and return values remain. A failed original device path can already have performed writes; only a refusal in the new scalar admission prefix precedes those device operations.

## Record address and global identity

For a completed next epoch N, the record slot is:

`slot = (N - 1) mod record_capacity`

The implementation divides N minus one by positive capacity, multiplies the quotient by capacity, and subtracts that product. The division is checked. The product is at most N minus one, so the wrapping multiplication and subtraction equal their mathematical unsigned results on admitted inputs.

Only the record address uses the slot. The record still stores N and the complete global previous epoch N minus one. Its address is `state + 128 + 224*slot`. At capacity 512 the final possible record ends exactly at 0x53c080, the unchanged exclusive reservation endpoint. Eight original qword stores cover the 64-byte record header, and forty unchanged four-byte copies cover the complete 160-byte IRQ frame. The header epoch is published after the record writer returns.

After E successful publications the retained global window is `max(1,E-C+1)..E`, where C is capacity. Older diagnostics are overwritten intentionally. The global epoch never wraps. Records beyond C remain untouched, but the module does not assume their initial contents or invent a sentinel initialization requirement.

## Strictly observable deadline horizon

The final published epoch equals the limit and enters the original stopped phase 3. The unchanged f13 reader accepts only phase 2. Consequently E equal to the limit is not a successful timestamp.

For origin A and required delta T, a usable deadline requires `A+T < epoch_limit` and an actual successful active-window sample at or after A+T. Starting from zero, the minimum limits are 650 for the 649-epoch threshold and 1,216 for the 1,215-epoch threshold. The overflow-safe admission condition for any such limit is `A <= (UINT64_MAX-17)-T-1`. These are arithmetic conditions; they do not guarantee scheduling, a successful rearm or a timely sample.

Successful f13 values remain distinct from BUSY (-16 as u64) and invalid (UINT64_MAX). Neither refusal becomes a timestamp. The existing BUSY service-and-retry protocol remains necessary.

## Preserved limits and ownership

The two original reader counters still require values below 1,048,576. A final permitted increment can make later admission fail. The original NIC frame/IRQ limits, rearm retry limit, pending/expired checks, manual stop and error paths remain. This is not an infinite clock or a promise of continuous liveness.

The retained IF-clear, sole-BSP, phase, PIC/PIT/NIC ownership and normal-access premises remain mandatory. All state, record, frame, DMA and code regions still require their existing mapped and physically nonaliasing layout. The underlying irq_load/irq_store functions use two 32-bit accesses per qword. Neither the source's effect list nor IF-clear provides an atomic SMP snapshot. Concurrent log readers and asynchronous mutation require a separate protocol; this candidate supplies none.

The old conservative credit `max(0,delta-1)*58976` cycles is retained under those same successful-operation premises. Record addresses do not participate in that calculation. No exact elapsed time, nanosleep, wall clock or general clocksource is qualified.

## Source and consumer evidence

The packet includes the four complete old/new function bodies, every ordered edit, full forward/reverse module equality, all twenty-eight function identities, 189 declared call relations and thirty-five typed phi edges within the modified functions. These are source-text and declaration checks, not HIA interpretation or machine verification.

The existing TCP and Linux-peer fixture generation relations were also reconstructed as complete text without importing their builders. Their preparation call still supplies only two arguments. Existing observers require the old magic/reserved header, linear records, and one saved record per IRQ. They cannot be silently reused after a wrap. `consumer-relations.json` lists these exact pending changes. The old quota-bounded elapsed-timespec view also remains a separate small-domain component; lifting its bound requires an independent overflow-safe design.

No old assertion is bypassed and no default route is activated by this packet. The new f10 machine ABI, compiler acceptance, stack use, device behavior and a new retained-window observer remain unqualified. The independently frozen static checker is a separate next source task; this packet invokes no HIA, compiler, native target, device, guest or old test.
