# x86-64 LDT reads

The optional ldt_read profile implements the two read operations of
modify_ldt (154). The [HIA routine](../src/disk_init_ldt_read.inc.hepta)
follows arch/x86/kernel/ldt.c for a task without an installed local
descriptor table. Function 0 returns zero without touching the buffer.
Function 2 clears and returns up to 128 bytes, the x86-64 default table.
A request crossing the accessible page clears its writable prefix and
reports EFAULT. The syscall returns errors zero-extended from 32 bits.

Functions 1 and 17 check the 16-byte descriptor size and user span.
Installing descriptors remains unsupported and returns EOPNOTSUPP for
readable inputs. Unknown functions return ENOSYS. No LDT entries are
installed, and the task keeps its original state.

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_ldt_read.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/ldt-read
python3 -I -S -B tests/check_disk_init_directory_stack.py build/ldt-read/guest.elf
~~~

The [test](../tests/test_disk_init_ldt_read.py) compares complete pages and
raw return values with a Linux x86-64 process that has no task LDT. A
private guard page tests the byte count cleared on faults. It never
passes a readable, correctly sized descriptor to a Linux write operation.
The hosted sweep issues a default read at every offset in the page. The
two boards check the cap, zero length, unaligned reads, partial faults,
invalid function numbers and zero-extended errors.
