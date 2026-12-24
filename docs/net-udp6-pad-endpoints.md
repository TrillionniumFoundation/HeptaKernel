# Native padding-only IPv6 UDP into existing bound endpoint FIFO

The [qualified Linux padding-only TLV/UDP profile](native-ipv6-padding-tlv.md) now has an opt-in local payload owner through the existing two endpoint binding table and staged FIFO. Only one HBH or Destination padding-only header, or first HBH then one Destination padding-only header, all complete original-C-valid pad-only options, followed directly by valid UDP. No arbitrary options, fragment reassembly, routing or transmission. The old direct and strict atomic paths remain exactly unchanged and share corresponding local bound port FIFO order with accepted pad profile.

- New `net_ipv6_pad_input_view` sequences original direct/atomic inspection; previous generic class4 remains diagnostic only and is never itself acceptance. The separately compiled padding-chain validator must actually return a valid UDP length/offset after exact admission. Actual old direct/atomic positive views and original unrelated refusals unchanged.
- New HIA `udp6_pad_owned_publish` validates exact returned raw offset56 or64 (frame payload byte70 or78), actual full declared capture, strict Pad TLV chain/order and UDP length. The shared bounded frame-layout function uses the exact qualified padding helper. Explicit computed source far enough to cover actual UDP data and destination port; copy only validated payload. Unchanged prior mailbox shape/generation/status and staged FIFO commit/take semantics.
- New `udp6_pad_endpoint_route` derives actual UDP destination port from strict native bounded layout, not a guessed constant or altered frame. Actual validated pad publisher and old staged FIFO route only into the selected bound owner. The previous direct/atomic owner path is delegated unchanged.
- All owner buffers are stable, valid, disjoint under exclusive owner; no IRQ/SMP atomic publication, no socket or forward/send.

## Actual Dot host native

```
PYTHONDONTWRITEBYTECODE=1 python3 tests/test_net_udp6_pad_endpoints.py --compiler /path/to/qualified/core --linux-source /path/to/exact/linux
```

Actual seventeen HIA subject .text byte-exact loaded image. Original Linux TLV(max_count0), skip/find C and independent UDP pseudoheader checksum/length plus independent two-endpoint FIFO reference. Whole 11976-byte table and output byte-by-byte compared on every accepted/refused operation.
- Full prior direct and mixed atomic host suites replayed through new opt-in: exact previous counters (1185 direct-only and 1079 mixed publish/take).
- New mixed 12,000 seeded actions plus explicit boundaries, port isolation and rebinding: 264 direct, 148 atomic, 384 one-pad, 188 double-pad publishes, 984 takes. 29 bind/27 unbind, 2,412 bad, 1,594 full, 1,605 unknown, 1,263 stale, 1,536 capacity, 1,554 busy, 67 empty and 26 other guards. Three actual compiled semantic mutants detected (wrong source payload offset, wrong dynamic port, layout check bypass).
- Exact shared native Pad parser/frame layout across publish and route compared independently; direct and atomic owner/selector source unchanged.
- Publish source SHA256 `5e3059719bdd4521e4d0eed2fdf0c6dbc51374221c4460326b8186f3a47d1e85`, native text SHA256 `c92cf81aad7baf64cc8db40d5f7487b4e13263c5ebd2b9253650cd553793b19e`.
- Route source SHA256 `fe2c3ff41c200c9c78a4ff7356573cd5addd6d09d1afbe3056af2a94d3fb96e6`, native text SHA256 `6f0e20affe686314714864d14ea24ad7783a2f85e126602dc56cc18e80c438e0`.
- Actual linked host image SHA256 `3067b467e25b2fd4abc03a7ba853d81c92af36e2af1aaa91f99fe3d7bc4c3430`.

Production socket, default route, general IPv6 option action handling, fragment reassembly, physical NIC and QEMU device qualification for this new pad path are separate gates.
