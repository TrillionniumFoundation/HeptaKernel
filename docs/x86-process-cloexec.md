# Inherited pipe descriptors across a live image replacement

The forked child runs on its own page table and enters the old image again
after both EFAULT and ENOENT. A zero-length write through descriptor 4
must still succeed before the third execve. Only a committed replacement
applies the close flags. The new HIA function f29 publishes the surviving
mask to the child's descriptor word. The parent has already closed its
own writer and is sleeping in wait4.

| Pipe flags | New image read(3) | New image close(4) | Parent read after wait4 |
| --- | --- | --- | --- |
| O_NONBLOCK | 8 bytes | 0 | EOF |
| O_NONBLOCK with O_CLOEXEC | EBADF | EBADF | 8 bytes |

Both variants use the same HIA object. Linux executes the corresponding
byte-identical 4096-byte ELF from the linked guest. The checker compares
the retained payload and exit status, verifies the full 20,712-byte guest
capture including all 31 syscall records, and checks timer frames on both
boards. The two archives contain 48 positive boots and eight refusals for
short storage or aliased roots. Across the positive cases there are 1,488
system calls and 3,168 switches. A replay checks both the image identity
and the Linux reference.

Run `tests/test_x86_process_cloexec.py` with the compiler, gate, entry,
syscall and QEMU options documented for the live exec profile. Select
`--cloexec` for the marked pair. Use a separate output directory for
each mode, and add `--replay` for saved captures under
`validation/x86-process-{inherit-exec,cloexec}-20261226`.

The implementation covers one nonblocking pipe with a single eight-byte
payload, descriptors 3 and 4, one child and the fixed in-memory executable.
It does not establish general file tables, dup, fcntl flag changes,
multi-threaded exec, filesystem ELF loading or complete Linux acceptance.
