# Native HIA unsigned integer-power qualification

The complete 1,327-byte HIA source is bound to fixed Linux int_pow. Actual correct HIA calls: 3145. Three separately compiled/admitted/loaded incorrect variants each have one observed distinguishing call. Original Linux C reference calls: 3148. Every raw u64 input and actual return is retained.

The pure scalar interface has no buffer or protected-page cases. The independent model uses Python modular pow, with the raw exponent explicitly normalized to 32 bits. Source-level correctness and termination are proved for the complete numeric domain in docs/native-linux-int-pow-v1.md.

Producer and independent root public Make saved replays pass: four static builds recomputed, 33 malformed-record refusals and four execution-blocking probes. Replays make zero new subject, original-C-oracle, compiler or library-load calls.

Standalone entry-inclusive stack peak: 1200 bytes; required policy budget: 7696 / 65,536 bytes. Default runtime adoption and guest qualification are separate obligations. Full Linux acceptance remains HOLD.

Archive SHA256: af26a8d10abf6a9ee8d6d971b54fe9a6dff2da1678eb708c74577abb8d0ca587

Archive bytes: 679372. Logical files: 290. Unique payloads: 141.

All owned payloads and original paths are retained by content. System tools remain explicit pinned prerequisites. The public retainer supports read-only --verify-archive with --expected-sha256. It does not extract or execute archived content.
