# Copied-value source evidence delta v3

Snapshot #440 16dc8b27247a9da4f9fd21a5a6bc7cc43fad6951. This small
evidence-only delta reconstructs the exact v2 receipt and every shard
to its original canonical logical ledger digest 77284751...; no
historical evidence or large native regression is rerun or rewritten.

It adds nine independently verified HIA candidate source/object
receipts, for a total of 72 indexed candidate source files, and five
new source locks, for a total of 51 locks and 52 fixtures. Three original
lock groups are explicitly reused without creating new original
observation coverage. The 38 new source excerpt occurrences consist
of 25 oracle-support excerpts, eleven **partial numeric expression
slices**, one copied branch observation (not complete original
kernel validation) and one isolated synthetic code-unit helper.
The combined old/new byte-interval accounting has 308 distinct
extracted locations; these are not original function counts.

Every one of the 56 full original file identities is compared both to
the original file content and to the exact original Linux commit
Git-tree path/blob (not only flattened basename or file digest).
This includes the corrected VDSO time64 constant path in the two
recent copied display suites. Source excerpts and fixtures are
reconstructed from the exact bytes. The previous v9 real closure and
new separate v10 extension receipts are kept distinct. Extension v10
has 14 real ELF objects (8 internal, 6 external), 52 exports, 15
relocations and 12,000 actual linked calls; no v9+v10 union linkage is
claimed. The new per-candidate typed provider receipts are exact,
not a new shared build.

The verifier requires only a checkout of these text evidences, the
flattened original file set, and read-only access to the pinned
original Git tree. Six in-memory drift controls refuse changed old
shard, original source, fixture, candidate source, candidate receipt,
and extension lock. Two independent runs reproduce identical
deterministic delta shards and receipt.

    python tools/verify_linux_blk_source_evidence_delta_v3.py --original /path/originals --linux-git /path/pinned-linux-repository --output /path/build

Original production code replacement remains false; no real device
access, no actual display/logging or settings, no full parser, and
no Linux coverage denominator or whole-kernel completion assertion.
