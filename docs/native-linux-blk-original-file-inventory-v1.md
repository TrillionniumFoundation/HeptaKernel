# Exact original block tree file-level observation gaps

This inventory concerns the ordinary #440 candidate-evidence lane only,
at snapshot bf98fafe54c37b962706010363d8590713221453 and pinned Linux
7595a62d45ee1a2297eafa5f2ef5d0a45142d84d. The original Git tree
metadata contains 103 block/ blob paths, including 98 C/H source
files (76 C and 22 H). All 98 source paths and original Git blobs
are retained in the inventory, including intentionally unmapped ones.
The inventory verifier does not open unmapped original source blobs.

Each source-file row links only exact indexed source evidence and
counts source-excerpt roles, not migrated source code lines or whole
functions. In this lane, 18 source files have copied-observation
evidence, four more only partial-expression observations, two only
oracle-support excerpts, and 74 no indexed observation/support.
Every row has kernel_source_replaced=false. No other lane's evidence
is counted and no source-file coverage or migration ratio is claimed.
Unmapped means no indexed candidate evidence here, not that a file
is necessarily eligible for independent ordinary migration; many
actual kernel state paths are out of this lane's scope.

The verifier reconstructs the exact previous v2 and delta v3 ledgers
from their immutable shards, adds the exact current seven candidate
source/object receipts and five new source locks, and verifies 79
candidate source identities in total. All 64 full mapped original
Git-tree paths (including headers outside block/) have matching
source blob identities. Source-role labels explicitly retain the
partial-expression-only distinction. New fixtures reconstruct from
their exact source byte ranges. A separate outside-block list is
excluded from the block/ inventory counts.

Two independent runs reproduce byte-identical inventory shards
and receipt, with five verifier drift refusals (old shard, delta
shard, new lock, current candidate receipt and original path/blob
identity). No native regression or whole-kernel build is performed.

    python tools/verify_linux_blk_original_file_inventory_v1.py --original /path/originals --linux-git /path/pinned-linux-repository --output /path/build

Original production replacements remain zero; no actual I/O,
settings, states, records or operations are executed. This is a
file-level evidence gap view, not a Linux completion metric.
