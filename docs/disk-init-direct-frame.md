# Direct return to syscall capture

Choose `--direct-frame` together with `--framepair-compiler` on the
observed callback. The previous paired profile is unchanged when this
option is absent. Use the same options with
`tests/test_disk_init_callback_frame.py` to run the native host checks.

## Proof of the shorter prefix

Architectural capture saves the 160-byte frame and executes CLD.
Its guard sequence already checks alignment before calling the
callback. The direct callback reserves eight bytes for alignment,
retains the explicit frame and stack scalar arguments and issues the
same HIA call. Its HIA source changes only the validated stack address
from 0x480f20 to 0x480f50. After the full-width action checks, the
resume epilogue releases those eight bytes and returns.

The original policies still establish the six-register order and
224-byte baseline. The new path is permitted only for the paired
result ABI. The checker derives 176 bytes from the capture, return
word and alignment word. It rejects use of any alias of RBX or
R12 through R15 across the reachable native instructions. The stack
analyzer separately binds RBP establishment, frame accesses, LEAVE
and balanced returns. The tested image covered 249,270 instructions.
Both the duplicate save and restore sequences and a redundant CLD
are absent, saving 21 bytes in the caller.

## Results

The host probes passed 527 direct and 526 prior paired cases. The new
owner explicitly rejected the previous stack address. Syscall and
callback peaks fell from 57,504 to 57,456 bytes, or 176,464 including
reserves. The four stack proofs retained their configured capacities.

PC and Q35 passed 20 fresh boots. Replay covered 1,344 native calls,
two traps and two returns to the high alias of syscall capture.
Trace checks cover all six callee-save registers and the paired
result at return. These workloads enter with zero in the saved
registers. They complement the static checks. Controls rejected
11,907 invalid cases. Prior paired replay and its 11,825 controls
also passed. Full Linux acceptance remains on hold.
