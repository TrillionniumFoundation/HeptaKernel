# Unprivileged identity transitions and no_new_privs

The [identity provider](../src/disk_init_identity_controls.inc.hepta)
extends the [capability profile](disk-init-capabilities.md). Real,
effective, saved and filesystem user and group IDs all have the
existing value zero. The task has no supplementary groups or
effective capabilities. The admission rules reflect this state.

| x86-64 operations | Behavior |
| --- | --- |
| setuid (105), setgid (106) | The current ID is allowed. The all-ones ID is invalid. Other requests return EPERM. |
| setreuid (113), setregid (114), setresuid (117), setresgid (119) | Each requested ID must be current or unchanged. |
| setgroups (116) | The CAP_SETGID check rejects the call before reading the count or list. |
| setfsuid (122), setfsgid (123) | Each returns the previous filesystem ID even on denial. |
| prctl (157) | PR_SET_NO_NEW_PRIVS (38) sets a persistent bit at task offset 122400. PR_GET_NO_NEW_PRIVS (39) reads it. The flag cannot be cleared. |

ID and option inputs use their low 32 bits. The four prctl
arguments following the option are checked at full width. No new
identity, capability grants, namespaces or privileged exec semantics
are introduced. Default images and full Linux acceptance remain
unchanged.

The reference paths are the pinned
[ID and prctl code](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/kernel/sys.c)
and [group logic](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/kernel/groups.c).

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_identity_controls.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/identity_controls
~~~

The [campaign](../tests/test_disk_init_identity_controls.py)
checks retained task bytes, register widths, corrupt flag states,
and failed transitions. A Linux child with empty capability sets
maps zero to its own UID or GID and compares requests on a separate
task. Only that child enables no_new_privs. PC and Q35 compare 34
return values and the full user page, including both getres calls,
then replay the saved observations.
