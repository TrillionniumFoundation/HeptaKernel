# Native readv/writev guest qualification — 2026-12-09

This directory retains the final successful native common-router vector guest
campaign. It is original observed evidence for a bounded stable-page profile.
Full Linux acceptance remains **HOLD**; general CPL0 faultable copying is not
implemented or qualified by this work.

## Observed result

- Production: PC and Q35 PASS, with 73 raw syscall captures and 66 native common
  routes per machine.
- Actual vector operations: 20 per production machine, 40 in the two positive
  runs. Every request, full user page, complete canonical state, and complete
  33,264-byte arena is checked.
- Independently compiled wrong result: PC and Q35 DETECTED at phase 45.
- Independently compiled half-page scatter: PC and Q35 DETECTED at phase 45,
  with exactly four differing user bytes and no canonical state difference.
- Each control returns normally from the compiled adapter and reaches the exact
  intended CPL3 `UD2` endpoint. An arbitrary crash is not accepted.
- Six actual exec publications; 330 raw captures and 292 common routes across
  all six runs. The two positive runs account for 146 raw captures and 132 routes.
- The identical 3,829-byte ELF executed on Linux, checked all 35 post-exec call
  results and its scatter witnesses, and produced the expected final file.
- All 249 frozen source inputs, compiler identities, pinned QEMU identity, and
  source derivations were reread and verified.

## Files and interpretation

`summary.json` contains compact results, exact source identities, toolchain
boundaries, Linux evidence, each observed endpoint, and report/archive hashes.
`artifact-index.json` lists every retained file's relative path, byte count, and
SHA-256. `raw-campaign-originals.tar.xz` contains all original files from the
successful campaign under `campaign/`, including:

- the outer and worker reports;
- all 249 original frozen source inputs and their manifest;
- the complete isolated workspace, original/derived fixtures, and native
  compilation inputs and outputs;
- exact linked guest ELF images and prelink receipts;
- all PC/Q35 `.frames`, `.stages`, `.trace`, stdout, stderr, and command results;
- independently generated complete root JSONL files and Core oracle artifacts;
- both actual compiled control sources, diffs, objects, and linked images;
- the actual identical-ELF Linux result.

Every archive member was reopened and rehashed against the index after archive
creation. The final outer report has SHA-256
`58311b805e26f8971b44c11e76023b597f5b069d47045477862d2d4877c89823`.
The identical Linux/guest user ELF has SHA-256
`dbc8fcb6257547782bef1e763443b25465b96f3f1f7f904d3808e4686754bcd7`.

The full byte semantics come from an independent Python object/vector model.
Private scratch is additionally predicted by Python orchestration of separately
Core-compiled unchanged old providers; this reuses the old provider algorithms
and does not claim those algorithms themselves are independent.

The one-page data view is `0x600000..0x601000`; unavailable segments use
`0x700000`. The identical ELF maps `0x601000` as a stack page, so that address
is deliberately excluded from unavailable-memory test cases. Both unchanged
staging functions still receive exactly 4,192 bytes; only the native router
receives the extended 33,264-byte arena.

See [`docs/native-vfs-iovec-guest.md`](../../docs/native-vfs-iovec-guest.md)
for the workload, comparison boundaries, native object counts, and reproduction
entry point. These records add bounded guest evidence for syscall 19 and 20;
they do not close any full Linux gate or general user-copy obligation.
