# Anonymous-map outline: ordinary source-model campaign

The candidate driver compares the original anonymous-map HIA source with the outlined source through the **unchanged** bounded Python model at Git blob `17640f77dd5ccaeb1a67042ca2006145cf1b286d`. It also compares both results with the independent map oracle from the original anonymous-map test fixtures.

This delivery is an **unexecuted source draft**. No Python AST parse, driver, HIA source-model entry, compiler, linker, native library, guest or workflow was run while preparing these files. The development-branch CI is a proposed route for the reviewed ordinary source campaign; this document does not report its outcome.

## Frozen inputs and fixture reuse

The driver binds the complete source-delivery manifest `3a54f390eb1584719c3e176a8d01554921c2d7e6` and all 17 files it names. Its original HIA input is `0d384efbc7d92e1ff6ffbcada1fb5be83343c2ce`; its outlined HIA input is `e2cf73ce9483e83217d7f3c8ba77aae2612fb275`. It records and rereads its own complete source as well.

The original fixture module, `8fb9d238776a1fb41c13445e990dffea1c3335b6`, contains a native loader. The driver never imports that module. It parses the frozen module as Python syntax and selects exactly 13 pure constants and nine function definitions:

- Constants: U64, PAGE, VA, WINDOW, LOW, HIGH, MAGIC, NX, SEED, MAP_PHASE, PROTECT_PHASE, MAP_BITS and PROTECT_BITS.
- Functions: words, word, book, decode_book, admit, transition, map_model, pattern and admission_cases.

Only those selected nodes are compiled as ordinary Python, with the required numeric/container builtins and struct. Module imports, native Campaign, Buffer, build helper and main are excluded. Each selected source span is recorded. The unchanged core itself is loaded from the same bytes that passed its fixed identity check, without a cached project import.

The admission fixture runs unchanged through a map-only inventory collector. The original transition fixtures are projected onto their map calls. The six original 48-step histories retain the original requests, frame selection and random-number consumption, including the draws formerly used for shadow A/D bits. Their shadow operations are omitted rather than simulated. This campaign cannot qualify the shadow provider, page tables or physical ownership.

Additional finite inputs exercise every page span from 1 through 64 for map/protect/unmap, every bit in the four book-header words, every opcode bit, generation/stale/MAX cases, wrapped ranges and simultaneous shape failures. The exact inventory and its total are generated from the pure fixture/oracle code before any HIA entry. No total case count is claimed before an actual run.

## Compared relation

Each planned ordinary case allocates two separate sets of guarded bytearrays, one per source. Both source returns and all request, reply and book bytes must match the unchanged independent map oracle. Complete allocations, observed guard prefixes/suffixes, payload spans and logical allocation identities are saved before and after.

For each of the six histories, the book allocation persists across calls independently for each source. Its next before-image must equal both the preceding actual after-image and the preplanned oracle state. This establishes ordinary source-model continuity for those recorded histories; it does not establish kernel process or MM lifetime authority.

There are three separate alias arrangements per source: request/reply, request/book and reply/book. The original model's unchanged caller contract must refuse all six attempts before a function entry, instruction, read or write. They are counted as six pre-entry contract refusals, not component returns.

## The eight extra reads are explicit

A read-only Python profiling hook observes calls to the original core's access_event method. It does not replace Machine methods, modify frame locals, change a primitive, or add a new HIA interpreter.

Each recorded event occupies six binary bytes, using the little-endian structure `<BBHBB`:

| Field | Meaning |
| --- | --- |
| kind | 0 read, 1 write |
| root | 0 request, 1 reply, 2 book |
| position | u16 offset relative to the view |
| value | observed octet |
| marker | 1 only while the new transition entry calls read_req |

The driver checks each journal against the original model's own event hash, read/write counters and complete resulting buffer bytes. For the outlined source it permits precisely eight marked request reads, at offsets 0 through 7, only after valid original shapes/book and a nonzero opcode. They must be contiguous, follow the original eight opcode reads, and precede every store. After removing exactly those marked reads, the complete binary journal must equal the original source's journal.

The new query/transition helper entry counts and the extra read_req call are checked separately. No equality of unnormalized access journals or complete private-call traces is claimed.

## Raw evidence and failure handling

The compressed JSONL trace contains complete inputs, oracle outputs, both source-model receipts, full allocations before/after and full binary access journals as hexadecimal. It is read to EOF and independently replayed as data after the source calls. This replay does not call the HIA model again.

The driver writes a pure fixture inventory, exact input snapshots, the complete trace and an original JSON report. It rereads all input files, all output identities, and the final report bytes. Fresh writes use exclusive creation; a failed write/readback removes only the new file. The outer failure path removes an unverified PASS before attempting fallible secondary inventory and failure reporting. A failed campaign remains failed and retains available original evidence.

Counters distinguish N completed differential cases, 2N source-model entries/returns, and six pre-entry caller-contract refusals. Every 25 completed differential cases, and at the end, the driver prints actual completed/return counters and flushes them. Finite-case steps and depth are recorded under the original two-million-step and depth32 bounds.

## Development-branch workflow

The workflow is restricted to `codex/hia-shared-vm-8180` and the exact 21 input/observer paths. It has contents-read permission, pinned checkout/setup-python/upload actions, Python3.12, no schedule, and no main-branch runtime route.

The CI observer starts the pinned driver once, with a 40-minute timeout inside a 45-minute job. It forwards already-written progress every five seconds, preserving the original stdout/stderr files. It verifies the complete child receipt and every child artifact, then seals raw files in a deterministic USTAR/GZip archive. Every member is read back against its original bytes.

The full archive, its manifest and the original CI report are also emitted in numbered base64 log parts of at most 4,096 characters, with exact byte/SHA256/Git identities. This provides an offline recovery path in addition to the ordinary artifact upload. Original JSON and u64-bearing data are transported as bytes, not reconstructed through JavaScript numbers.

The standalone driver command, after source review and with the fixed checkout, is:

```sh
python3 -I -S -B tools/check_disk_init_anon_map_outlined_source.py \
  --root CHECKOUT \
  --output FRESH_DIRECTORY
```

No compiler, native subject, library, guest, physical allocator or provider is part of this campaign. Even a successful future source-model run would not establish native equivalence or close the retained 76,480-byte component policy requirement against a 65,536-byte reservation.
