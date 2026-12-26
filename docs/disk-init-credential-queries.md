# Initial-task credential queries in the disk-init frame bridge

This opt-in x86-64 profile uses the same immutable zero UID and GID as the
existing getuid, geteuid, getgid and getegid paths. Saved IDs are also zero.
The sole initial task has no supplementary groups. This profile provides no
credential mutation, per-task credentials or user namespace translation.

The HIA fragment replaces the fallthrough after existing identity queries
in the original frame bridge. Raw frame admission, process checks, low 32-bit
syscall decoding, saved arguments, result publication and the remaining
dispatcher are shared. The provider is rebuilt in its original position
among all 102 runtime objects. The builder first requires an exact rebuild
of the original object from current source against the frozen capsule.

| Syscall | Behavior |
| --- | --- |
| getgroups (115) | Signed low 32-bit size below zero returns -EINVAL. Otherwise the empty list needs no copy and returns 0. |
| getresuid (118) | Write real, effective and saved UID in argument order. |
| getresgid (120) | Write real, effective and saved GID in argument order. |

Each ID needs four bytes in the fixed user page at 0x600000. Each complete
interval is admitted immediately before its store. A bad pointer returns
-EFAULT and preserves all earlier stores. Misalignment, repeated pointers
and overlapping destinations are permitted. The operation assumes stable
exclusive mappings. Other mappings, fault recovery during a store and
concurrent access are outside this profile.

The ordering follows [kernel/sys.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/kernel/sys.c)
and the group count follows [kernel/groups.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/kernel/groups.c)
at the project lock. The host test calls the actual linked usercopy entry
on nonprivileged paths and compares the complete frame, user page, context
and canaries. Its separate Linux calls check actual write ordering with
the host's own credentials.

Use the compiler in compatibility/hia-link-disjoint-toolchain-lock.json
and a fresh output directory.

~~~sh
python3 -I -S -B tests/test_disk_init_credential_queries.py \
  --compiler "$DISJOINT_COMPILER" --output build/credential-queries
~~~

This command builds both ELF formats and runs host tests only. It does not
requalify the complete machine stack or select a new default kernel.
