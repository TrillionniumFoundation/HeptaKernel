# Short arguments across a live x86 execve

A child enters the syscall from ring 3 while its parent sleeps in wait4. The same 4096-byte executable runs directly on Linux. Both executions check two arguments, an environment string, a clean writable segment and exit status 37.

HIA validates and snapshots both vectors before changing the executable mapping. Only bytes before the first NUL survive. Both null pointers still select the minimal stack. Populated vectors must contain exactly two arguments and one environment entry followed by nulls. Every vector and string must be eight-byte aligned and wholly inside the child data page. Each string may contain up to seven bytes before its terminator. The last full word in the page is valid.

The original code checks EFAULT for an invalid path address, a string outside the data page and a vector crossing the page boundary. It checks ENOENT for a missing name and E2BIG for an unterminated word or extra argument. These capacity errors reflect this profile's bounds. The final call builds a 16-byte aligned stack with argc, argv, envp, AT_PAGESZ, AT_ENTRY and AT_NULL.

The syscall journal occupies bytes 2176 through 3071 of the arena, between the callback slots and timer log. Each positive boot checks 27 calls, task frames, timer records, user pages and final parent state.

```sh
python3 -ISB tests/test_x86_process_arguments.py \
  --compiler "$COMPILER" --gate "$GATE" --entry "$ENTRY" --syscall "$SYSCALL" \
  --qemu "$QEMU" --output validation/x86-process-arguments-20261226
```

Append `--replay` to check existing captures. Arbitrary vector lengths, unaligned strings, disk-backed loading, dynamic linking and credentials remain open. This uses the fixed two-segment executable on the single-CPU two-task scheduler.
