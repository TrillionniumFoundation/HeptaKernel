# Native HIA Linux ordinary child wait status

Implemented is the common **numeric event encoding**, after a caller has
obtained an ordinary child event. The original pinned Linux input is
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`:
`kernel/exit.c` and `include/uapi/asm-generic/siginfo.h`.
The freestanding HIA object exports one SysV x86-64 scalar routine with
three unsigned 64-bit input words. No user memory is accessed.

| Kind | Payload | Core flag | Linux wait word | waitid code | waitid status |
| --- | --- | --- | --- | --- | --- |
| 1 | Exit argument | 0 | Low byte of argument shifted 8 | CLD_EXITED | Low byte of argument |
| 2 | Signal 1–64 | 0 or 1 | Signal plus optional bit 7 | CLD_KILLED or CLD_DUMPED | Signal |
| 3 | Signal 1–64 | 0 | Signal shifted 8, plus 0x7f | CLD_STOPPED | Signal |
| 4 | 0 | 0 | 0xffff | CLD_CONTINUED | x86 SIGCONT (18) |

The result packs the Linux wait word at bits 0–31, the waitid code at
bits 32–39, and waitid status at bits 40–47; the remaining bits are zero.
The result is an internal scalar, not a userspace siginfo buffer. Invalid
input returns all ones, which cannot collide with a well-formed result.
The caller supplies the core flag from an already classified event; the
routine neither creates a core dump nor decides whether it occurred.

The locked HIA compiler emits the object directly. The native differential
includes all 65,536 low exit-word inputs, mixed allowed/refused wire values,
and 1,280 fixed full-width samples. A compiled always-zero negative control
must be rejected. Twelve ordinary events are obtained from actual Linux x86-64
host children. For each live event the harness observes waitid with WNOWAIT
before collecting waitpid, so both APIs attest to the same specific event.
Core-bit behavior is checked against the pinned source oracle, not a live crash.
The test proves exact loaded .text identity and no unresolved HIA symbols.

```sh
python3 -I -S -B tests/test_linux_child_wait_status.py \
  --compiler /path/to/native-compiler --linux /path/to/pinned-linux \
  --report /tmp/linux-child-wait-status.json
```

This does not implement child enumeration, task exit/reaping, ptrace events,
process groups, credentials, wakeups, user copies, or the wait4/waitid syscall
entry points. It does not close a Linux ABI row. Full acceptance remains HOLD.
