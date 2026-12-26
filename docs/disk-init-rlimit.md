# File descriptor limits for the single-process disk-init guest

The [HIA extension](../src/disk_init_rlimit.inc.hepta) answers x86-64
`getrlimit` (97) and query-only `prlimit64` (302) for RLIMIT_NOFILE. Both
limits are eight, the actual size of the descriptor table. This fixed profile
has no higher hard ceiling or adjustable soft limit. It reports capacity
independently of the number of open descriptors.

The [pinned syscall table](../tests/linux_reference/preadv_locked/arch/x86/entry/syscalls/syscall_64.tbl)
and [resource control flow](../tests/linux_reference/getrusage_values_locked/kernel/sys.c)
define the supported call order. The resource and PID use the low 32 bits.
Pointers retain all 64 bits. The HIA route checks the following conditions
before any write to the user window.

| Condition | Outcome |
| --- | --- |
| Non-null new limit outside the fixed page | EFAULT before PID lookup |
| PID other than zero or the initial task's PID 1 | ESRCH |
| Resource number at least 16 | EINVAL |
| Proposed soft limit exceeds the hard limit | EINVAL |
| Other attempted mutation or valid unimplemented resource | EOPNOTSUPP |
| prlimit64 query without a result pointer | Success for NOFILE |
| Remaining result pointer outside a complete 16-byte range | EFAULT |

An admitted output receives two little-endian 64-bit words. No mutation is
reported as successful. The ordinary setrlimit syscall is unchanged. The
bounded user page uses all-or-nothing admission. General partial copy faults,
other processes, permission checks, changing limits and additional resources
remain open.

## Verification

```sh
python3 -I -S -B tests/test_disk_init_rlimit.py \
  --compiler /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/rlimit-guest
```

The [builder](../tools/build_disk_init_rlimit.py) layers this route on the
credential and uname profile. It preserves the 102-object count and the
original frame geometry. Supply a new output directory.

[Host tests](../tests/test_disk_init_rlimit.py) compared all bytes of the raw
frame, page and 122880-byte context, plus canaries, across 5,887 directed
resource requests. A separate child set only its own descriptor limits to
eight and matched 38 raw Linux calls with the native route. The guest PID 1
was translated to the child's own PID. Other checks retained the prior uname
and credential campaigns on the same library.

PC and Q35 each ran 25 returning syscalls and one exit. The CPL3 program
opened descriptors 0 through 7, observed EMFILE on the next open, queried
both limits while full, closed descriptor 3, reopened it, and queried again.
The complete terminal pages matched on both boards. Both saved QMP replays
passed. Default image selection and whole-kernel qualification are unchanged.
