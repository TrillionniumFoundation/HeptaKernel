# Per-descriptor flags during a live fork and exec

Run `tests/test_x86_process_fcntl.py` with the compiler, gate, entry, syscall
and QEMU arguments from the [exec profile](x86-process-exec.md). Use a new
output directory. The default case sets the reader flag and `--clearfd`
clears it. Add `--replay` with the respective
`validation/x86-process-{setfd,clearfd}-20261226` directory to check saved
captures and run the Linux reference again.

A single HIA object implements F_GETFD and F_SETFD on the two inherited
pipe descriptors. Each process has a separate descriptor word. F_SETFD
uses the low bit of its argument, preserves the other descriptor and
publishes the new state using cmpxchg. The child changes only descriptor
3 after checking that the previous exec attempts retained access.

| Child action | Read after exec | Close writer after exec | Parent flag after wait | Data left for parent |
| --- | --- | --- | --- | --- |
| F_SETFD with 3 on an unmarked pair | EBADF | 0 | 0 | 8 bytes |
| F_SETFD with 2 on a marked pair | 8 bytes | EBADF | 1 | EOF |

The parent also observes EBADF for its closed writer. The child checks
an unallocated descriptor and queries both ends before and after the
update. The Linux reference uses fcntl, executes the same second ELF,
and checks the parent's independent flag and payload after waitpid.
Each of 48 positive boots captures 39 system calls and 62 hardware timer
interrupts. Eight additional boots exercise rejected roots and lengths.
The journal keeps syscalls at words 260 through 415 and timer records
at 416 through 477 of the private supervisor page.

This two-task profile has no arbitrary descriptor allocation, shared
file table across threads, dup operations or generalized fcntl dispatch.
