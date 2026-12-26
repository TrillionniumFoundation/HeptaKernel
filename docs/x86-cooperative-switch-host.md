# Cooperative x86-64 switching on a Linux host

The [host test](../tests/test_x86_cooperative_switch.py) links a pinned
HIA switch object with the [ready set](../src/x86_ready_set_v1.hepta),
[stack selector](x86-task-stack-selector-v1.md) and [metadata updater](x86-task-stack-update-v1.md).
A [C fixture](../tests/fixtures/x86_cooperative_switch.c) drives a single
thread with 64 retained task stacks. It supplies the scheduling cursor,
initial C entry points, task data and independent observations.

## Reproduction

Use x86-64 Linux with GCC, GNU binutils and the pinned kernel-tlb compiler.
The test expects the unrenamed object emitted by the context-switch
compiler. Its SHA-256 is
`32040df0b73ecf9919af6b6e70e387b9789fb2176e44eb33612aa875735cdf2a`.

~~~sh
python3 -IB tests/test_x86_cooperative_switch.py --compiler "$HIA_COMPILER" --switch-object "$SWITCH_OBJECT"
~~~

The runner copies inputs to temporary files and uses `objcopy` to alias
the switch object's `f0` to `hia_context_switch`. It compiles each companion
module twice and checks both native identities. It compares the 31-byte
switch body with the final linked executable and verifies the direct call,
register push and pop order, outgoing SP store and incoming SP load.
This is a position-independent host executable. The expected return PC
is calculated relative to its relocated observer function.

## What each switch checks

* A pristine frame begins 64 bytes below the top of a separate 16 KiB
  task stack. Consuming six saved words and one return address leaves
  the correct System V alignment at C entry.
* The observer carries six independent per-ticket values across every
  call. The verifier inspects the linked loads and stores to establish
  which array element GCC assigned to each of R15, R14, R13, R12, RBX
  and RBP. It refuses a different mechanism such as a spill. The fixture
  checks the six values and exact return PC in the actual inactive frame
  from the opposite stack. Every returning invocation also checks the
  restored values. The 64 final task yields remain suspended.
* Tasks keep their own volatile data and invoke nested C calls at four
  depths. Each resumed call chain checks its local data. The host checks
  stack bounds, the low 128 bytes and neighboring canaries, the exact SP
  selected on every resumption, stale generations, wrong CPU refusals
  and the CPU-local maximum sampled depth.
* The runner independently reconstructs every ticket, task order, data
  marker, previous saved depth, peak, yield, sleep, wake and retirement.
  It repeats execution and compares the complete address-independent
  traces. Two extra executions alter only the observer's expected return
  PC or register mapping. Both must report an observation failure.
  Twenty-four modified traces must also fail replay.

## Observed scope

On Linux x86-64 with GCC 13.3 and GNU binutils 2.42, each 64-round run
produced 4,096 claims and 8,192 actual HIA switches. There were 64 first
entries, 4,032 resumptions and 64 retirements. The fixture checked 49,152
saved register values and 48,768 restored values. Each yield, wake before
release and wake after release path ran 1,344 times. The four sampled
depths were 456, 648, 840 and 1,032 bytes. These observations describe
suspension points only. Additional call depths inside the host or kernel
are outside this measurement.

The default trace SHA-256 was
`5f7826c21c2e64519e027b4b395017ce0c261a761fe5fb54331e9c18303b5c11`.
Runs with `--rounds 2` and `--rounds 128` also passed, including the two
observer controls and all trace controls in each case.

The test runs serially in one Linux process with one logical scheduler
CPU. It never starts a guest or changes address spaces. All task storage
stays allocated until process exit. It does not exercise preemption,
hardware interrupts, parallel dispatch, user/kernel transitions, general
register-file preservation or safe reclamation of task storage.
