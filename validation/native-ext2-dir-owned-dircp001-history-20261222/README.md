# Historical DIRCP001 enumeration candidate

This capsule preserves a separately implemented and executed directory transaction candidate. It is **not installed as the repository's current enumeration implementation**. The selected integration base is commit `4d415721ae34e922131843d79eefdb325ef86b29`, whose `DIRENUM1` module and six-field plan remain authoritative.

## Actual execution

| Retained run | HIA compiler invocations | Begin entries | Enumerate entries | Original owner entries | Core gate entries |
| --- | ---: | ---: | ---: | ---: | ---: |
| Native campaign | 13 | 32 | 39 | 8 | 1 |
| Saved-build execution | 0 | 32 | 39 | 8 | 0 |

Both processes exited zero and reported PASS. Each run also independently replayed all 79 complete trace rows against its byte oracle. The saved-build row **executes the native entry points again**; it is not the zero-call saved verifier used by the subsequently published DIRENUM1 campaign. Eight source/inverse unit tests passed. The capsule retains four earlier diagnostic compiler invocations, including the first whole-module failure and the isolated enumeration failure, so the complete retained compiler count is 17. Those failed attempts are not converted into successful qualifications.

The formal build has six ordinary objects, 15 ABI records and six relocation edges. Before and after the two campaigns, all 88 declared source inputs matched. Actual calls compare entire roots, guard bytes and accessible native mappings. The linked executable text is checked and loaded through a sealed memfd.

The copy phase is scripted in these tests. Actual owned usercopy calls, user-buffer writes, final d_off patches, guest boots, CPL3 capture and default-runtime integration are all **zero**. Linux acceptance remains HOLD.

## Why the source is kept inside the capsule

Eight private code files have names that overlap the independently published implementation. Their exact full bytes and Git identities are in `summary.json` and the archive manifest. Do not copy those files over current main.

| Boundary | Historical DIRCP001 | Selected main DIRENUM1 / field plan |
| --- | --- | --- |
| Enumeration HIA source | 74,209 bytes, SHA256 `e4ba2b3862d507b53656553870b8348a8676e45caba755d1a3261499a6f3770a` | 50,207 bytes, Git blob `a5bb22be2310a363124f940d67e2e9bdf83d51ce` |
| Raw frame | Complete 160-byte frame inside owner protocol | Enumeration takes an already captured request; capture remains a separate perimeter |
| Protocol | DIRCP001, 256-byte control plus 160-byte raw frame | DIRENUM1, request snapshot and reserved-zero intervals |
| Candidate validation | Independent earlier candidate checks | Additional snapshot-count, slot-reserved, full type, source/stage terminator and name checks |
| Partial replay | Historical request-count handling is retained as executed | Full original count is restored after replay |
| User-field writes | No actual copy implementation qualified | Published ordinary field plan specifies previous d_off, ino, reclen, type, NUL, then name; still requires a real copy caller |

The integration direction is to reuse the published probe/replay and field plan. A separately named outer perimeter can keep raw160 + plan320 + control128 in the existing 3200-byte tail of the 327-page workspace. No result in this capsule qualifies that future perimeter.

## Contents and verification

`raw-evidence.tar.xz` contains 908 regular members: 907 original files plus its internal manifest. The original files total 29,663,632 bytes. The manifest records full lengths, SHA256, Git blob identities, modes and 127 original-path aliases for copied source/tool prerequisites. It includes all eight private sources, compilation outputs and failures, complete native root observations, reports, source snapshots, exact execution drivers and original MCP job receipts.

The archive was independently opened and every member's complete bytes and mode compared with the corresponding original. Duplicate or missing member names are rejected. Every original alias was read again. `archive-readback.json` records this verification; it runs no new compiler, native entry or guest.

Archive SHA256: `969dbc90b0e2eab1cae78e14959d08752fabca3bc0f6b69ec0ccc9c233453e2a`; length: 3,632,320 bytes.

The complete capsule retains absolute original paths as evidence, not extraction destinations. Extract into a private directory and use the manifest for review. Re-execution still requires the recorded compatible host environment, including Python standard-library and dynamic-loader dependencies; this is not a complete operating-system image. The private documentation inside the archive is preserved exactly as it stood before integration review and does not supersede current main documentation.

All counts in this directory belong to this DIRCP001 cohort. They must not be added to or substituted for the published DIRENUM1, field-plan, owner, Linux-host-reference, or guest qualification counts.
