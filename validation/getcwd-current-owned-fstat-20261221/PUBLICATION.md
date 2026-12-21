# Publication transport for current102 owned-fstat R2

Eight ordered slices, each at most 1 MiB, are published under parts/.
archive-parts-1m.json records the local files, order, sizes, SHA256 values and
Git blob identities. archive-parts.json retains the producer's original slice
identities. Every original slice was reproduced from the single downloaded
archive and checked against its producer identity. No payload was downloaded
twice or recompressed.

Reassemble the parts in manifest order. Verify every part's byte count and
SHA256 and verify the complete archive as 8,044,552 bytes, SHA256:

    1b38b3702b19c0faf7ab1d22a98981b6bf94390fb670b4a7c7c8d2759e711c77

Then follow README.md and keep both Python byte verifier files together. The
3,315,874-byte source-version manifest and complete fresh/native/tool manifests
remain inside the archive, without duplicating the manifests in Git.

Independent local CLI readback verified every one of 2,918 members, exact byte
identities, types, modes and complete tar identity. The 123 chunk receipts bind
one fixed remote version. The local command, full output, exit status, transfer
receipts and gzip-compressed chunk journal are published alongside the slices.
This artifact readback ran zero guest, compiler or semantic oracle commands.

R2 retains four qualified PC/Q35 A/B boots and four successful independent
saved full oracle replays, with 140 calls/returns, 70 fstat calls and 3,324 native
copied bytes. The earlier R1 FAIL and its two historical PC guests, old source
versions and full failure logs remain separate. PACKAGING-HISTORY.md explains
the separately retained first byte-packaging attempt's argv spelling failure.

R1/R2 each retain 606 sources. Their 608 distinct (path, bytes, SHA256) identities
preserve the two changed paths without replacing the original failure report
or its old source snapshots. getcwd calls remain zero; whole-Linux acceptance
remains HOLD. Local default readback checks external manifest mappings and
the locally retained fresh compressed archive identity; it does not perform a
new full external archive member replay. README.md lists the explicit external
native and two tool archives and compatible host requirements.
