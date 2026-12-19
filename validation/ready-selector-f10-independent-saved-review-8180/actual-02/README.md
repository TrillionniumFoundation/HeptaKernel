# f10 independent saved-data reader — second failed observation

The new v2 reader `20be031d2ec76cb4998b1330348515f2c1c25a0b` was invoked exactly once under recipe `018575e34e5a652bb6337a49d62d40cdcfb4b0a2` and ROOT gate `a244b391bdc608dac084a3cf777c18c60a12229d`. Its original synchronous terminal `c62a9b` exited 1. This version is permanently stopped; the earlier `a9445c` failure remains separate.

The failure occurred in `raw_graph` at the first LEA operand, text offset 27033. The reader required every memory-shaped operand to describe a 64-bit dereference. The fixed original decoder represents LEA as address formation with `access: "address"` and `width: null`. It does not describe a memory load.

A new read-only enumeration examined all 400 saved instruction records and all 309 explicit memory-shaped operands. There are 161 real reads and 142 real writes, all with width 64, and six address-only LEAs with null width. Those six are at offsets 27033, 27040, 27390, 27397, 27516 and 27523. Every common address-width, segment, base/index/scale, displacement and RIP field conforms. A separate whole-pinned source read located the original `decode_one` branch that deliberately emits this representation. Neither inspection invokes the original decoder or either reader.

The proposed repair must distinguish those six fixed address-only cases from real qword reads/writes. It must retain exact sites/raw encodings, 64-bit destination registers, RBP-relative displacement, all complete source/byte/graph constraints and all original premises. This packet does not execute any repair.

## Retention

Stdout is empty. The complete stderr and `failure.json` are identical 33,771-byte files, SHA-256 `07577993b25b2fded25e525918f479460f9c0414e9d9d0c8acc47167b5e6e161`. The output directory contains only `failure.json` and no success report.

All 26 before/after identities and exact stat strings were retained by the failed invocation. The new independent retention read `c2f41f`, exit 0, re-read all 26 files (5,868,597 bytes) and checked equality with both original receipts. The full sources, original transports, stdout/stderr and diagnostic records are preserved in this packet.

This is not an independent-reader pass. Later trace, entry and frame checks were not completed by this version. No prior author, decoder, interface, target, compiler, emulator, guest, owner or loader was called. No hardware or full-kernel qualification follows. A future correction requires its own immutable source, recipe, source review, fresh paths and explicit first-observation gate.
