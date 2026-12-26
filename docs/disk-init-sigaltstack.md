# Alternate signal stack configuration

The [sigaltstack provider](../src/disk_init_sigaltstack.inc.hepta)
extends [rseq](disk-init-rseq.md) with syscall 131. It stores the
alternate stack address, flags and length in task bytes 122704
through 122727. Stack queries use the saved user stack pointer to
report SS_ONSTACK, SS_DISABLE and SS_AUTODISARM. The profile uses
the x86-64 minimum size of 2048 bytes.

The input record is copied before an update. An invalid input leaves
the configuration intact. A fault while returning the old record
can happen after a successful update. Aliased records preserve this
ordering. The full 24-byte output has zero padding. Stack configuration
is separate from asynchronous signal delivery and signal frame
construction, which remain unsupported. The profile does not model
dynamic xstate size requirements. Default images and full Linux
acceptance remain unchanged.

The reference paths are the pinned Linux
[signal code](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/kernel/signal.c),
[stack predicates](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/sched/signal.h)
and [x86 UAPI](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/arch/x86/include/uapi/asm/signal.h).

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_sigaltstack.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/sigaltstack
~~~

The [campaign](../tests/test_disk_init_sigaltstack.py) checks
overlapping records, on-stack refusals and partial output faults.
The Linux child compares registrations, queries and failed output
pointers, then disables its alternate stack. PC and Q35 compare
14 results and the whole user page, then replay both observations.
