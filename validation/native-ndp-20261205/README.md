# Native IPv6 Neighbor Discovery checkpoint

PASS for the fixed owned-address response and typed e1000 multicast filter setup.
Full Linux acceptance remains HOLD.

The host report contains 1,109 accepted and 2,914 refused native calls, eight
protected memory cases and eight detected protocol mutations. The device
report contains 30 PC/Q35 runs, actual DMA frames, independent byte oracles,
full multicast-table snapshots, PCI snapshots and detected fault controls.
The two normal runs each receive 85 frames and emit 43 matching replies.

`device-receipts.tar.gz` preserves raw MTA/PCI receipts and guest output.
`checkpoint.json` binds the implementation, tests, compiler provenance in the
full reports, command lines and compressed evidence digests.
The unselected fixture macro was checked to produce a byte-identical object.

This is not a neighbor cache, NUD, full IPv6 implementation or a wholly HIA
boot path. See `docs/net-ndp-native.md` for the contract and remaining work.
