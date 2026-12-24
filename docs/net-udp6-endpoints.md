# Bounded local UDP6 endpoint binding and two independent native FIFO owners

Opt-in bounded endpoint table, not a general socket API, route installation or external packet transmission. Preserves actual direct-only UDP checksum/length validator, native staged four-slot FIFO and prior exclusive mailbox unchanged. No IRQ/SMP/concurrent accesses; caller exclusively owns stable, disjoint table/frame/control/output views.

Exact table 11976 bytes: magic U6EP + four reserved zero bytes; two 5984-byte records (status u8 and three reserved zero, binding generation LE u32, local UDP port as two network bytes, six reserved zero, existing 5968-byte FIFO). Native table validation checks both records and both FIFO rosters (head/tail/count, enqueue/dequeue epochs, all four slot statuses/generations/shape), port/status and duplicate bound port. An unbound record requires canonical empty FIFO epochs zero. Payload bytes are owned by existing FIFO semantics.

- `udp6_endpoint_bind(command8,reply,table)`: index u8, operation u8 (0 bind/1 unbind), nonzero port in wire byte order, expected bind generation u32 LE. Bind rejects stale, occupied, duplicate port, zero/invalid fields, generation exhaustion. Unbind requires exact bound port/generation and **empty** associated FIFO, resets that FIFO bytes to canonical zero epochs/empty slots, zeroes port, increments binding generation and publishes unbound status last. Other endpoint unchanged. No generation wrap.
- `net_udp6_endpoint_receive(frame,table,empty_state)` first invokes actual original direct UDP dispatch/checksum/length validation. Native route selector reads actual destination port of that validated frame and validates the whole table; no bound port returns -ENOENT, bad/non-direct frame -EBADMSG. Selection yields bounded queue view + current epoch. Actual existing staged FIFO receive (including the original UDP validator) writes only that endpoint on success; full endpoint returns -ENOSPC with both owners unchanged. Double validation is intentional candidate composition, not an optimization claim.
- `net_udp6_endpoint_take(command9,reply,table)`: index, expected binding generation, expected dequeue epoch; native selector rejects stale binding even if FIFO epoch reset after unbind. Valid selection delegates actual existing staged FIFO take; output/other endpoint unaffected on refusal. No delivery to an unbound port or stale endpoint identity. Port demux and output selection are native HIA; non-HIA adapters only sequence and construct proven fixed subviews.

## Actual host closure

```
PYTHONDONTWRITEBYTECODE=1 python3 tests/test_net_udp6_endpoints.py --compiler /path/to/qualified/core --linux-source /path/to/exact/linux
```

Actual native eleven HIA subject .text byte-exact loaded image. Independent table plus two FIFO references using original Linux C parser and independent checksum/length oracle; full 11976-byte table and consumer outputs compared after every operation. Explicit full endpoint A while B continues publish/take, duplicate/zero port, busy unbind, wrong port, stale bind after reset, epoch exhaustion; 12,000 seeded interleaved actions and final drain. 105 bind +105 unbind; 1,185 publishes and FIFO takes, 667 full, 323 empty, 1,619 stale, 1,222 insufficient capacity, 1,762 busy, 43 duplicate, 2,661 unknown/unbound, 909 malformed frame, 355 other guards. Four actual compiled semantic mutants rejected (duplicate port, unbind while nonempty, wrong-port route, stale binding token). All helpers of table validation exactly identical across three HIA entry modules.

- Bind source SHA256 `1ed11909225b56fe96cbfe97ed1f2b6f54c448674b0dc398d1e5c66d17a75bc8`, route source SHA256 `956f5580da50c99c58e69bc6cad35e2a87a556ec94a46883560fb05428fcae`, take-selector source SHA256 `5438980f4108abe7c10590e8fe4b59390492c084bb2e12f402bc9d81f97c2419`.
- Native text SHA256 bind `da40128a44d9c27caf562714e0db83b0eff766e6e8a3aceba06b5e792599352a`, route `d87641be1bc7e9d5dc27ecac574bafb372fc9b33998dcff6e430a92d35fa6c37`, take-select `8fa747bf9fd696d6f25f2ba78628ac440d83a699337d68af290a06a65e8c603c`.
- Linked host image SHA256 `b6c2b671414fdba50d59f270c93c557a043d71ad12827683fe05ba0975bfe69f`.

Actual QEMU dual-port RX interleave/lifecycle, production socket binding/unbinding, physical NIC and owner synchronization are distinct later gates.
