# Native exclusive four-slot UDP6 staged FIFO candidate

This opt-in bounded receive FIFO builds on the already-qualified direct UDP classifier, unchanged checksum/length validator and exclusive single-slot native mailbox. No default route or socket/forwarding/TX integration. Exclusive owner must supply disjoint valid buffers; no IRQ/SMP/concurrent accesses and no claim of atomic memory publication across arbitrary readers.

## Queue layout and staged semantics

Exact 5968-byte queue: 16-byte header (magic U6Q4, count, head, tail, reserved zero, LE u32 enqueue and dequeue epochs) then four 1488-byte [single-slot mailbox](net-udp6-owned-mailbox.md) records. Head/tail must equal respective epoch low two bits; enqueue≥dequeue and difference=count≤4. Each selected slot generation is floor(epoch/4); all four roster generations, reservation bytes, status, and length/port shape checked by native selector/commit. Epoch wrap refused.

HIA select validates whole queue and expected operation epoch; stale returns -EAGAIN, full -ENOSPC, empty -ENODATA, invalid shape -EINVAL, epoch exhausted -EOVERFLOW (no writes). The assembly adapter uses an actual disjoint 2969-byte private stage. Select copies exactly chosen slot into stage and emits slot offset/local generation. Prior native single-slot publish/take executes against stage, never against real queue or real consumer output. Actual publish requires original admission/parser/class0/UDP checksum+length acceptance. Full/stale/shape rejection precedes that operation and preserves queue. Actual take respects caller capacity through bounded staging; inability to take leaves queue and reply untouched.

Native commit revalidates header and all four original slots, expected operation epoch, stage offset and local generation, transitioned stage slot shape and result length. Publish proves bytes beyond new payload unchanged. Take proves all staged payload bytes cleared and every staged output byte equal to still-owned previous queue payload; capacity rechecked. Only after all checks, native commit copies staged output on take, writes one exact transitioned slot, then updates relevant epoch, index, count. FIFO epoch/order retained. Stage is an internal owned trusted handoff, not a public authentication protocol. Rejecting malformed stage leaves actual queue and consumer reply byte-identical.

Public receive takes frame, mutable queue, four-byte LE expected enqueue epoch; take takes four-byte expected dequeue epoch, mutable payload reply, mutable queue. Return payload length or exact error. No automatic overwrite or retry; full means explicit no-commit backpressure/drop for caller to handle. Preserved FIFO data belongs to queue after successful receive copy, regardless of RX source reuse.

## Actual host result

```
python3 tests/test_net_udp6_fifo.py --compiler /path/to/qualified/core --linux-source /path/to/exact/linux
```

Actual native eight HIA subject .text byte-exact loaded image. Independent Python FIFO reference uses original extracted Linux C parser plus independent UDP checksum oracle for eligibility, exact whole-queue bytes and payload after every operation. Twenty-four explicit full/wrap cycles and 10,000 seeded interleaved actions, final drain, epoch-exhaustion and direct stage tampering/capacity controls:
- 1,201 publishes and 1,201 takes preserve FIFO data; 3,304 full refusals, 66 empty, 2,131 stale, 2,264 insufficient capacity, 318 invalid-frame, 67 additional guards (including stale stage selection, malformed stage, forged consumer bytes, header/slot corruption and stage ABI).
- Four actual compiled semantic mutants detected (full boundary, epoch equality, altered staged take data, epoch advance).
- Selector source SHA256 `99811a01c6cb3b81c049177aa886723a352230d527eee8edb147a2baf319115d`; commit source SHA256 `9a47edc548465deee4f8be49561876a601bb983edb76ae7bd54aa640ab890067`.
- Native selector text SHA256 `9bed424492472f1a144932087e3053b2a7a9e1eebfe32ff67ca1e2c14b1e6aa8`; native commit text SHA256 `a2a89dc557c7e2749caa6c44c82050c9781b44ddff37515b5f7131742bcaa7de`.
- Loaded composite image SHA256 `7bb75fa39a4594d17b856b5dd4c5c66a62be69142a4b553c7e507986cb36f174`. Native existing single-slot source/text preserved.

The bounded FIFO public calls qualify a receive owner, not a general socket or actual production receive queue. QEMU RX recycle/retained data/physical NIC are separate gates.
