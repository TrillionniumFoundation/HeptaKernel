# Native HIA fixed-point logarithm qualification

The complete 36,095-byte HIA program implements both versioned scalar log2 and log10 entries from the fixed Linux source. Correct HIA calls: 5518. Three separately compiled/admitted/loaded incorrect implementations each have an observed distinguishing call. Original unmodified Linux C calls: 5521. Complete raw u64 inputs and packed actual returns are retained.

Each return combines the original numeric low word with the number of reached WARN_ON(1) requests in its high word. The C wrapper observes actual reaches inside the original source. The 256-entry original table is bound both to generated HIA constants and to the loaded readonly C table before and after calls. Actual kernel warning diagnostics and caller integration remain open. Original KUnit expectations are covered, without claiming execution of the kernel KUnit runner.

Producer and independent root public Make saved replays pass: four static builds, eight export paths, 44 malformed-record refusals and four execution-blocking probes. Each replay makes zero new subject, C-reference, compiler or library-load calls.

The maximum entry-inclusive standalone stack peak is 10096 bytes; required policy budget is 34384 / 65,536 bytes. Full Linux acceptance remains HOLD.

Archive SHA256: e5009454283ab55fec1ad1c9ca050254a41d5bfb21937c8b79732690e2f87efa

Archive bytes: 641816. Logical files: 278. Unique payloads: 145.

All owned bytes and original paths are retained by content; system tools remain explicit pinned prerequisites. The public retainer supports read-only --verify-archive with --expected-sha256 and performs no extraction or target execution.
