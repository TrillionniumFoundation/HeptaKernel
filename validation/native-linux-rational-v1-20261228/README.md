# Native HIA LP64 rational approximation qualification

Correct HIA calls: 7,049 (7,000 ordinary and 49 protected host-memory cases). Three separately compiled and admitted incorrect implementations have actual distinguishing calls. Total HIA calls: 7,052. The C wrapper and its separately observed getter each have 7,052 calls; the wrapper observes 6,858 entries into the unchanged original algorithm. The complete attempt/return event count is 42,312. These are separate counters.

All four raw u64 arguments, return statuses, complete resident roots and guards, actual loaded HIA/C text, original compiler/linker outputs, and protected-process records are retained. Accepted views have allocations covering their entire declared lengths. The implementation writes only the first 16 bytes. INT64_MAX is a formal acceptance bound, not an allocated test view. Above-limit and inaccessible-pointer refusals are labeled raw-ABI negatives.

The original C and header are preserved byte for byte at Linux commit 7595a62d45ee1a2297eafa5f2ef5d0a45142d84d. LP64 unsigned wrap, including 2*t, is preserved; this is not a claim of ideal global approximation over degenerate inputs.

Producer and independent root saved replays each pass four original static builds, four export paths, 62 malformed-record refusals, and four execution-blocking probes. They make zero new target, C-wrapper, getter, compiler or library-load calls. The standalone body uses 6,184 bytes; the entry-inclusive peak is 6,192 bytes. The unchanged stack policy requires 22,672 / 65,536 bytes.

The final published author is repaired after the qualification acquisition. An isolated pure-Python regression records eight guard-edge/parameter bypasses accepted by the original author and refused by the fixed author, with 20 fixed structural refusals. All four complete generated HIA programs and ABI contracts, plus the source lock, remain byte identical. Native and saved replay reports remain bound to the frozen original author and input snapshot. No replay against the changed public-author identity is claimed.

The first failed shallow local clone and initial Python preflight refusal remain in the complete original process documents. No observations or large-u64 text were normalized away.

Archive SHA256: 8f30863199995dbb6df17f4accacf029ea98a5ca7e1c419de74e2f24cb5ae627

Archive bytes: 1485596. Logical files: 356. Unique payloads: 171.

The content-addressed archive preserves owned bytes and their original paths; /usr tools remain explicit pinned prerequisites. Read-only --verify-archive with --expected-sha256 checks every member without extraction, relocation, target execution, or rerunning the original qualification/proof gates. Full Linux acceptance remains HOLD; no default adoption, guest, device integration, or privileged physical-memory operation is established by this batch.
