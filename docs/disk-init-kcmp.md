# Resource comparison for the initial task

The [kcmp provider](../src/disk_init_kcmp.inc.hepta) extends
[migrate_pages](disk-init-migrate-pages.md) with syscall 312.
Both PIDs must identify the initial task. The six task-resource
selectors report equality for that task. KCMP_FILE validates both
descriptors through the existing file graph and compares their
live open description identities. Duplicate descriptors compare
equal, while two opens of the same inode compare unequal.

The profile orders unequal descriptions by their internal numeric
slot. No kernel address enters the result. Linux chooses an opaque
ordering, so the Linux comparison checks equality, stable order
and antisymmetry. The guest and native frame tests additionally
verify the specific ordering used by this profile.

KCMP_EPOLL_TFD checks a complete 12-byte slot, then validates the
two descriptors. The current graph contains no epoll instances,
so a live ordinary descriptor fails that check with EINVAL.
Cross-process inspection, epoll instances and additional resource
graphs remain open. Full Linux acceptance and default profiles
are unchanged.

See [Linux kcmp](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/kernel/kcmp.c),
[the slot ABI](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/uapi/linux/kcmp.h)
and [the epoll lookup](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/fs/eventpoll.c).

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_kcmp.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/kcmp
~~~

The [campaign](../tests/test_disk_init_kcmp.py) sweeps descriptor
pairs and all slot pointer offsets. Its Linux child needs working
kcmp support and compares 1251 calls. PC and Q35 each check 24
results across open, dup, dup2 and close, then replay both traces.
