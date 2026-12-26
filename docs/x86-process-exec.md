# A static child image across fork, execve and wait4

A parent forks, enters a blocking wait after 62 IRQ0 interrupts, and
lets the child replace its running image. The execve path is HIA in
the native syscall dispatcher. Its only executable is the in-memory
file `/second`, a single 4 KiB ELF64 ET_EXEC image with two program
headers and no interpreter. A read-only executable mapping at
0x40000000 and a separate writable non-executable zero-fill page at
0x40001000 implement the two PT_LOAD entries.

The child first probes a bad pathname pointer and an absent name.
The accepted path has a fixed address and uses null argument and
environment vectors. The loader compares the ELF header and both
program headers against the supported layout before publishing a
new code mapping. It checks the active child root, changes only its
leaf entry, reloads CR3 locally, clears the child data and stack pages,
and supplies one empty argument, a null environment and a minimal
auxiliary vector with AT_PAGESZ and AT_ENTRY. The return gate receives
a new RIP, stack and register state. The syscall record uses zero for
the accepted transition. No ordinary success return reaches the old
program.

The second program checks its stack and the entire zero-filled page,
obtains its PID and parent PID, leaves a witness in the new data page
and exits with code 37. The parent resumes in its original address space
and reaps once. The bad-magic fixture changes one bit in the ELF file.
The caller must observe ENOEXEC with its original pages still present.
The two fixtures use the same compiled kernel object.

Each test also extracts the guest's second page, checks the complete
ELF digest, and invokes Linux execve on those bytes with the same null
vectors. The host must support running a static x86-64 program from its
temporary directory. Each replay checks the full saved frames, both
writable address spaces, trap log, generation transitions and syscall
outcomes.

```bash
for v in exec bad-elf
do
    args=()
    if [ "$v" = bad-elf ]
    then
        args+=(--malformed)
    fi
    python3 -ISB tests/test_x86_process_exec.py "${args[@]}" \
        --compiler "$COMPILER" --gate "$GATES/irq-switch.o" \
        --entry "$GATES/user-frame.o" --syscall "$GATES/syscall-capture.o" \
        --qemu "$QEMU" --output "validation/x86-process-$v-20261226" --replay
done
```

For fresh runs remove the replay switch and use new output directories.
This process guest has one CPU, two task slots, a fixed page table and
a pinned in-memory file. Filesystem lookup, general ELF layouts,
nonempty argv and envp, dynamic linking, signals on exec, sibling
threads and descriptor close-on-exec remain open.
