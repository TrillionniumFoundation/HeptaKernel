# Rename using two RAM root directory descriptors

The optional root_rename profile resolves both directory arguments
to renameat and renameat2. Each argument is checked independently.
A valid directory descriptor selects the same single RAM root as the
working directory for its relative name. Both O_PATH and ordinary
directory handles can appear at either endpoint.

The [HIA adapter](../src/disk_init_root_rename.inc.hepta) reads the
source descriptor and path from RDI and RSI, then the destination
descriptor and path from RDX and R10. It reuses the existing descriptor
graph and restores both original register values in the task snapshot
and outgoing frame. Names, flags, directory rows and inode identity
remain the responsibility of the existing RAM rename operation. The
profile retains the fixed directory table and single-level namespace.

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_root_rename.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/root-rename
python3 -I -S -B tests/check_disk_init_directory_stack.py build/root-rename/guest.elf
~~~

The [test](../tests/test_disk_init_root_rename.py) changes the Linux
working directory before issuing raw rename calls through two handles
to the same private directory. It checks the identities and modes after
moves, exchanges and rejected requests. Hosted tests also cover aliased
descriptors, the last byte of the user page and unchanged error state.
PC and Q35 check both inodes after exchange and subsequent moves.
