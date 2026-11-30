# Native numeric eventfd2 setup (HOLD)

This component takes the raw x86-64 Linux eventfd2 argument words in a
16-byte little-endian request, `(initial_count, flags)`. It narrows both
to their low 32 bits as the Linux entry does. With a 16-byte exclusively
owned output state, valid calls install the initial count and semaphore
mode in [the HIA eventfd counter](eventfd-counter.md) format. The two
components are linked and invoked independently by the fixture.

The first 24 bytes of the reply are `(status, O_NONBLOCK bit, FD_CLOEXEC bit)`.
The u32 return repeats status. Unknown flags and invalid buffer shapes
return EINVAL without modifying the state. A short reply returns internal
code 1, without writing to the input, output or state. Only the flags
EFD_SEMAPHORE (1), EFD_NONBLOCK (2048) and EFD_CLOEXEC (524288) are accepted.
The latter two are deliberately distinguished: status flag on the open
file description versus per-descriptor flag. The caller must supply
disjoint buffers.

The host fixture invokes the actual x86-64 eventfd2 entry, observes
F_GETFL/F_GETFD, and compares readiness and the first read of both the
real descriptor and the resulting HIA counter. The two local reports
each include 280 raw operations (112 invalid flag outcomes), 136
successful high-word alias cases, 288 HIA counter calls after setup,
2,500 native shape/capacity checks and five compiled mutation controls.

Not implemented: guest syscall/descriptor table installation, rollback
on resource exhaustion, scheduler wakeups, usercopy, kernel signalers and
process ownership. No original acceptance gates are closed.

Run `python3 -I -S -B tests/test_eventfd2_admit.py COMPILER NEW_OUTPUT_DIR`.
