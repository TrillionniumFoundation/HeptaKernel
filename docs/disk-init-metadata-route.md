# Shared metadata dispatch

The [metadata route builder](../tools/build_disk_init_metadata_route.py)
extracts the dispatch predicate from the user-copy frame of the
[RAM advice profile](disk-init-ram-advice.md). The frame still reads
the raw syscall number and command as 32-bit values. It calls
[metadata_route](../src/disk_init_metadata_route.inc.hepta) with two
scalar arguments. The ordinary metadata provider returns a Boolean
without reading or writing the task state. Only claimed operations
enter memfd_dispatch.

The builder compares the selector against the exact instruction order
from the previous frame. It checks nine helper bodies, reuses eight
already present in the metadata provider and copies the time selector
from the frame after verifying it against the file provider. The
ordinary file provider remains byte-identical. The standalone front
shrinks by 5,363 source bytes. No new syscall or task memory is added.

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_metadata_route.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/metadata-route
~~~

The [campaign](../tests/test_disk_init_metadata_route.py) checks the
selector against an independent syscall and command table. It verifies
the exact imported and exported signatures, call counts, relocations
and linked machine code. Four changed source inputs and seven changes
per ordinary object must be rejected. The campaign repeats the
guarded file profile, Linux comparisons and PC and Q35 guest workloads.

This is an optional layout for the existing bounded file operations.
The default image and full Linux acceptance remain unchanged.
