# Normal Linux parent/child wait reference

The local `process-wait-linux-reference-1` campaign passes on a separate host
process and on PC/Q35 guests using the fixed Linux 7.3.4 source
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. This is reference evidence:
there are zero HIA calls and zero HeptaKernel guest executions in this campaign.

Each execution creates 64 children, one at a time. An owned pipe prevents the
child from exiting before the parent observes `wait4(..., WNOHANG) == 0`.
The parent then releases the child, performs a blocking wait, and repeats wait
after the event was reaped. The three observed results are respectively zero,
the child's PID, and `-ECHILD`. All status destinations are fully allocated,
with 64-byte guards on both sides. A normal exit writes exactly four status
bytes, equal to `(raw_exit_code & 255) << 8`; the other bytes stay unchanged.

Eight exit values, two selections (ANY `-1` and the exact positive PID), and
four options high-word patterns give 64 fixtures. The high-word patterns are
zero, `1 << 32`, `1 << 63`, and `0xffffffff00000000`; the low options are
zero or WNOHANG. Inputs contain requests, never expected responses.

| Execution | Fork calls | wait4 calls | Normal child terminations observed |
| --- | ---: | ---: | ---: |
| Separate host process | 64 | 192 | 64 |
| Pinned Linux PC | 64 | 192 | 64 |
| Pinned Linux Q35 | 64 | 192 | 64 |

The pinned total is therefore **128 forks and 384 wait4 calls**, with 128
normal child terminations observed. The 192 host wait4 calls are kept separate.
All complete PC/Q35 case rows match. Re-reading every raw observation adds
zero calls. Each execution checks 6,144 payload bytes and 24,576 guard bytes.
The final report binds 33 run artifacts, six source inputs and all 15 retained
Linux build artifacts; all are re-read before success is recorded.

The exact Linux bzImage remains SHA256
`52b1ce0eaf4ea3abeb520607170fd0b57c7449a480ae558e71a1695558516e88`.
The captured QEMU 10.0.13 runtime verifies its own file manifest before launch;
its executable is SHA256
`d3c1a558ad220e77a4412048c8d96b44f8c2b41c7ad2a4ecfe522a4b122fe067`.
The observer is a static freestanding Linux reference program with no ELF
interpreter or unresolved symbols. Common transport and record utilities are
reused from the TLS reference module and included in the source closure.

## Boundaries

This observes one independent single-thread child at a time. It does not
qualify HeptaKernel process creation, actual task ownership, blocking/waking,
physical resource teardown, default wait4 routing or atomic event consumption.
It does not cover waitid, WNOWAIT, groups, reparenting, rusage, signals,
stop/continue, namespace translation or PID reuse. Whole-system acceptance
remains HOLD. These observations are inputs for later source-bound HIA
event/plan comparison, not a replacement for that comparison.

## Reproduction

```sh
python3 -I -S -B tests/linux_process_wait_normal_reference.py \
  --kernel-build "$PINNED_LINUX_BUILD" \
  --qemu "$QEMU_WRAPPER" \
  --qemu-binary "$QEMU_BINARY" \
  --output build/linux-process-wait-normal-reference
```

The raw header, every complete record, syscall counts, observed kernel release,
build commands, output files, source snapshots and final report are retained.
The fixed Linux source semantics are in `kernel/exit.c` and
`include/uapi/linux/wait.h`; the source identities also appear in the
[process lifecycle audit](https://github.com/TrillionniumFoundation/HeptaKernel/blob/b8cf7cd0656f4990e800d31a11dcaf7aca9e05a8/docs/native-process-lifecycle-integration-audit.md).
