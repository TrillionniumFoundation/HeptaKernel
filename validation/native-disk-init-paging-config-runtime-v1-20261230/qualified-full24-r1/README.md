# Complete runtime103 paging-configuration qualification capsule

This immutable batch preserves the original runtime103 builder, full 24-case
producer and original independent aggregate, their retained runtime101/102
ancestors, the 13-profile compiler restoration, the paging component and saved
component replay, the qualified QEMU runtime, and the exact source/capsule inputs.
The producer observed 24 actual guest boots; the independent aggregate observed
the same 24 saved cases and started zero new guests. The 22 successful paging
configuration observations are state observations. Internal configuration calls
were not directly traced. Full Linux acceptance remains HOLD; this batch neither
qualifies runtime104 nor installs a default runtime.

`qualification.json` binds the original completed report identities and exact
counts. `members.json.gz` records every archive member's name, size, SHA256 and
mode. `source-closure.json` records dedicated source inventories without merging
historical role-specific identities. `capsule.json` gives ordered bounded parts,
the complete compressed and uncompressed tar identities and exact totals.
`readback.json` records the complete byte/name/mode readback and unchanged-source
check. Packaging executed zero compilers, native subjects or guests and did not
rerun the original semantic qualification gates.

## Check the published parts

Run from this directory with a standard Python 3 supporting the standard-library
gzip/tarfile modules:

```sh
LC_ALL=C LANG=C /usr/bin/python3 -I -S -B capsule_readback.py --capsule "$PWD"
```

The utility admits all parts, hashes the concatenated gzip stream, validates all
tar member bytes/names/modes and the full uncompressed tar identity. It rejects
links, special entries, unsafe names, duplicates and missing/unexpected members.
No archive-controlled pathname is passed to generic tar extraction.

## Restore the captured files

Optional `--extract-to /absolute/absent/destination` performs the same complete
admission before creating a fresh destination, then writes only admitted regular
files and directories. The destination's parent must already exist and be
canonical. The utility never overwrites an existing destination. Archive member
`payload/` maps to that destination. It preserves bytes and POSIX modes, not file
ownership, timestamps or hard-link topology.

Original reports retain their exact absolute paths rooted at
`/home/qian-qi/heptakernel-0095-work`. Restoring to any other root permits byte
inspection only; the original semantic validators still require those original
paths. For their later replay, use a fresh isolated host/filesystem where that
absolute root is absent, restore there, and provide the original host tool
identities required by the retained reports. Never restore over the live campaign.
The capsule contains the qualified compiler/QEMU trees and their restoration
capsules, but is not a full operating-system image. System Python (including
sealed memfd support), GNU/e2fs tools and their required shared environment remain
external prerequisites recorded by the original evidence. No path rewriting,
replacement compiler, substituted guest case, or weakened verifier is implied.

The source snapshot is commit `450a7dafa9d8e6957291b7597082ba612afea89d`.
The changing outer cold-memory report, runtime104 outputs, active Git metadata,
and publisher Git metadata are deliberately absent. The full unpartitioned gzip
archive remains in task storage and is not a Git object; each published part is
at most 8,388,480 bytes. Publication status is established by a separate Git
receipt, not by this archive readback.
