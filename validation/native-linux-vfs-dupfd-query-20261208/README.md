# Default native F_DUPFD_QUERY composition evidence

This directory retains the complete original host campaigns for the router
in implementation commit 966de670a7527ab667a3afe2b038a734dfb51724, based on the
standalone provider commit 3472af9f561ddc2f27990c65b4bb3844c7a7986e.
The [runtime document](../../docs/native-linux-vfs-dupfd-query.md) states the
ABI, qualification counts and remaining limits.

The first original attempt remains FAIL after its production comparisons
completed: a test assertion still expected ten retained provider objects
instead of eleven. The second attempt is PASS. The production HIA source and
native object bytes are identical across the attempts. Repeated subsets and
negative controls are not additional positive feature coverage.

The archive contains both full run trees, both original command logs, all
frozen source snapshots, the final current source union, the raw candidate
commit and tree, and the packaging and offline verification scripts.
The raw candidate objects are rehashed as Git objects. Six source-input maps
are checked against their frozen bytes, and all final source inputs match the
qualified current source. No guest or whole-Linux acceptance is claimed.

The compressed manifest binds each regular member's exact name, size,
SHA-256 and original permission mode. Every member is read back; a fresh
extraction is also compared byte for byte with original modes. Original
files retain their bytes, hashes, modes and mtimes. The verifier performs no
execution of archived code:

    python3 -I -B validation/native-linux-vfs-dupfd-query-20261208/verify-evidence.py

The receipt records the archive digest, native 12-object/23-ABI/11-relocation
composition, complete final counts, source identities, observed Linux release
and all limitations. The compressed final report is an exact copy of the
original final report. Full Linux acceptance remains HOLD.
