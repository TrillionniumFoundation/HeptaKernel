# Writable and read-only native HIA block evidence

The authoritative `campaign/report.json` inside `originals.tar.xz` passes four
ordinary device executions. One unchanged frozen image runs on PC and Q35 with
both writable and explicitly read-only file/raw backends. HIA negotiates the
actual offered RO bit, performs 48 reads and 12 writes, and refuses 12 further
write attempts with full-u64 `EROFS` before publication. Sixty device requests
complete; refusal attempts are not counted as completed device I/O.

Every run compares all initialized/completed/refused context and DMA bytes.
The read-only refusals preserve queue metadata, request descriptors and
counters, and later reads continue successfully. The host compares 24,576
read payload bytes and 262,144 complete final disk bytes. A separate archive
review independently reconstructs all four final disks from their original
bytes and the six source/destination transformations.

`summary.json` binds the final native source, native object, complete guest
image and archive. `artifact-manifest.json` hashes every archived regular file;
all archive members were reread against their originals. The report retains
all source and tool identities and complete source copies. Both compiler runs
use an empty PATH and produce byte-identical native objects. The renamed text
and both ELF load containers are checked against that object.

The preceding successful development campaign is retained separately because
its workflow source still contained an incorrect source-path trigger; the
final campaign freezes the corrected workflow. It adds no device coverage to
the four authoritative executions.

Used flags/lengths and the acknowledged ISR remain bounded observed diagnostics.
The campaign does not qualify power-loss durability, reset recovery, interrupts,
SMP, arbitrary DMA ownership, mounted filesystems or default boot integration.
Remote CI reproduction is a separate result. Whole-Linux acceptance is HOLD.

See [the access-mode contract](../../docs/native-virtio-blk-access.md) and the
machine-readable ABI for the exact entry, error ordering and resource scope.
