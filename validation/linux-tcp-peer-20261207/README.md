# Real Linux TCP peer evidence

- `build-attempt1.tar.xz`: original failed first network reference build (missing pinned loopback source / Ethernet menu prerequisite).
- `network-build.tar.xz`: successful separately built pinned upstream Linux network kernel, expanded config and original build receipts/logs.
- `polling-originals.tar.xz`: first actual Linux socket qualification; PC and Q35 PASS, both VM exits 33.
- `polling-final.tar.xz`: final make-target qualification with explicit 512-byte EOF receive request and independent original syscall-count checks; both boards PASS.
- `intx-originals.tar.xz`: original unpaced INTx campaign; PC FAIL (both exits 35), Q35 PASS (both exits 33); aggregate FAIL.
- `intx-reviewed.json.gz` / `intx-review.tar.xz`: read-only review of exact original INTx files, precise PC deassert blocker and exact Q35 wire/owner verification.
- `summary.json`, `frozen-inputs.json`: concise results, limits, archive identities and all recorded source/executable hashes.

Packet stream files contain QEMU's four-byte network-order length prefix followed by each original Ethernet frame. Guest serial streams and debug-port binaries remain unmodified. The host constructs no packet and adds no packet pacing. Existing HIA targets are unchanged. Linux socket success is separate from the unimplemented Hepta guest socket syscall ABI. Full Linux acceptance remains HOLD.
