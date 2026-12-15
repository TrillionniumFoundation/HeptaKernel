# Mapping ordinary host: strict XZ and complete source preflight

This adopts only the reviewed host/doc from `a6fb6989`, the original full behavior workflow, complete author/peer records, and actual root preflight. Current production HIA, all six object pins, the JSON-stable `0fdb` builder, and fixed stack policy remain unchanged.

All four journals use streaming XZ, preset 3. They retain every original JSON row, actual before/after payload, tail, guard, address, dormant root and retirement identity. The complete **7,940-case** campaign, 528 reuses and 48 dormant roots are unchanged. Compression affects storage only; it does not remove recorded data or alter subject calls.

The intermediate `31c94` source had a decoded-EOF gap because the standard reader can ignore a non-XZ suffix after a complete member. It was not executed. Final `a6fb` adds a 912-byte bounded verifier: one decoder, 65,536-byte physical reads/output chunks, 64 MiB decoder cap, required decoder EOF, empty unused data, physical EOF, full compressed byte count and complete file identity before/after. All four streams are verified after close and before JSON replay; final encoded identities and original decoded EOF assertions also remain required.

Root independently reconstructed the whole **58,906 → 60,209-byte** host forward and backward. Of 35 old top-level regions, **33 are byte-identical**, execute/replay change only in the proven codec/verification locations, and one new helper is added. Of 22 inherited helpers, **20 remain byte-identical and two change explicitly**. Complete author and independent peer evidence are in the adjacent strict-XZ directories.

Actual source preflight passed **11 Python parses, 11 complete shell parses, 10 embedded Python parses, six complete original static steps, all 203 native source bindings and six actual object pins**. [preflight/report.json](preflight/report.json), [tool-receipt.json](tool-receipt.json), [root-transform.json](root-transform.json) and every full parsed script preserve the originals. Whole workflow bytes remain the original `ff75c5ff`.

[campaign.py](campaign.py) runs a fresh full preparation followed by the complete ordinary native campaign and immediate full-original preservation. This commit records source/preflight qualification; the launched campaign's final result belongs to its separate closed records. Zero subject calls applies to the preflight, not to the later running campaign. Physical mapping/retirement, CR3/leases/zeroing and full Linux acceptance remain open; overall acceptance is **HOLD**.
