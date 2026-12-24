# Ordinary supplied CRC64 guarded host PASS, conservative stack HOLD

Two cold reverse-order builds of the exact qualified CRC64 BE/NVME numerical code and pinned providers pass ordinary 16KiB pthread stack with a live 4KiB caller reserve, two actual anonymous stack guard page faults, separately guarded read-only 16KiB anonymous supplied data mapping, two actual input guard faults, exactly 38 checked calls per order. Inputs end at the logical inaccessible page (including maximum 16384 bytes). Malformed shapes, null-empty and caller reserve/input/output canaries are explicitly checked.

The same strict already qualified ordinary fixed-frame decoder covers the entire linked text with exact direct call/branch graph. Each published entry has a conservative native stack excursion 5184 B, seven frames, hence unchanged engineering formula 3*(5184+8)+4096=19672 B, greater than 16384 B. The original conservative gate remains HOLD even though both actual host guard runs pass. No threshold, caller reserve, or input/output domain is relaxed.

This is anonymous supplied checksum numerical host evidence only. No actual kernel stack, IRQ, device, filesystem, network, cryptographic/security, architecture dispatch, actual KUnit suite, timing, or production acceptance.
