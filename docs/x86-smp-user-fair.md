# Native weighted dispatch on four CPUs after CPL3 work

The [guest harness](../tests/test_x86_smp_user_fair.py) starts the
existing [kernel rejoin](x86-smp-user-rejoin.md) workload. Its two APs
take the original CPL3 preemptions, return to the kernel, complete the
user retirement checks and run the two kernel jobs. The BSP records
that entire 570,864-byte observation and releases four controllers
into a new cooperative phase. Every CPU runs two additional tasks on
fixed private 16 KiB stacks.

The [fixture](../tests/fixtures/x86_smp_user_fair.S) calls three
existing, independently compiled HIA objects. Each one is compiled
twice and its exact object hash and linked text are checked. The
previous user bodies, timer gate, user entry, kernel text, task
switch primitive, root management, release and rejoin sections stay
byte-identical. The fixture redirects completed CPUs to a barrier and
uses only the existing kernel address space. The first phase retains
all the previous trace, page, stack and retirement checks.

## A scheduling decision that selects a native stack

Each CPU owns one group and two task records, both pinned to that CPU.
The nice levels are 0 and 10, with weights 1024 and 110. Their slot
order is reversed on alternating CPUs. Each controller runs the same
32-round loop with its own memory. A ready barrier and a completion
barrier include all four CPUs.

1. The [CPU selector](task-fair-cpu.md) computes eligible group and
   task masks and the weighted deadline choice. Both runnable slots
   belong to this CPU.
2. The [waiting policy](task-fair-events.md) selects the oldest local
   waiter after three missed opportunities, otherwise keeping that
   choice. Its HIA step function updates both ages.
3. The final one-based choice indexes the two saved stack pointers.
   The controller calls the existing native context switch with the
   selected stack pointer. It has no fixed alternation schedule.
4. The resumed task records its actual RSP, CPUID identity, persistent
   slot and grant count. Its own [HIA accounting](task-fair-vruntime.md)
   call computes the new task score. A second switch returns to the
   controller, which charges the group and commits the returned
   records. Callee-saved task state survives successive suspensions.

The CPU and task assignments are fixed at boot. The additional phase
uses cooperative yields with interrupts disabled. Its 1 ns grant is
an accounting unit, independent of wall-clock duration. The waiting
policy intentionally changes weight proportions. The phase has no
live migration, timer-based task wakeup, Linux scheduler integration
or reuse of its final suspended stacks. The HIA choices apply to
kernel tasks after CPL3 work. The earlier CPL3 timer decisions still
use their original path. The assembly fixture supplies startup,
stack setup, call sequencing, observations and the final stop.

## Evidence

Each boot adds four 8,192-byte records. The independent host model
uses the exact rational weighted and waiting references, computes
both charge results, derives stack addresses and compares every byte,
including the untouched regions. The record also contains the
controller stack, saved controller and task stack pointers, and
the final queue, affinity and age arrays.

Each controller exercises six actual negative calls. These use a
short snapshot, an out-of-range CPU, an impossible owner, a foreign
waiting mask, a served bit outside the active mask and a short charge
record. A refusal bitmap and an unchanged 48-byte destination witness
are required. Each board's first capture also runs one change per
64-bit observation word through the comparison.

## Measured results

PC and Q35 each completed three fresh boots with four TCG CPU
threads. Raw and packed replays verified the same 603,632-byte
observation per boot and the original interrupt traces.

| Metric | Each boot | Six boots |
| --- | ---: | ---: |
| New stack-backed tasks | 8 | 48 |
| HIA dispatches | 128 | 768 |
| Waiting overrides | 28 | 168 |
| Service grants at nice 0 | 96 | 576 |
| Service grants at nice 10 | 32 | 192 |
| Additional native context switches | 256 | 1,536 |
| Additional HIA accounting calls | 256 | 1,536 |
| Rejected guest calls in the added phase | 24 | 144 |

Every CPU granted 24 rounds to its nice 0 task and 8 to its nice 10
task. The independent comparison also refused all 8,192 single-word
changes across the two first captures. The original CPL3 phase still
observed 768 user timer interrupts over six boots. A separate previous
version regression booted PC and Q35 once each and replayed both the
fresh captures and the six original archived captures.

The longest direct numeric HIA call chain in the added phase uses
10,624 bytes of the controller stack and leaves 54,912 bytes. The
worker charge chain uses 5,216 bytes, plus 16 bytes for its initial
layout, leaving 11,152 bytes. The test counts saved frame pointers,
return addresses and allocated frames per path. The controller and
worker switch frames are 56 bytes each.

## Reproduction

Set `K` to the pinned kernel compiler, `QEMU` to the qualified launcher,
`HIA_DISJOINT` to the numeric HIA compiler, and `TASK`, `CLOCK` and
`DUAL` to the original switch object, IRQ clock and dual-gate bundle
directories. Run from a complete checkout. Each fresh output must use
a new directory. The replay commands rebuild and compare the image
before checking all observations.

~~~sh
export HIA_DISJOINT
function run_profile() {
    local suite="$1"
    shift
    python3 -IB "tests/test_x86_smp_user_${suite}.py" \
        --compiler "$K" --qemu "$QEMU" --switch-object "$TASK/switch-task.o" \
        --clock-gate "$CLOCK/clock-entry.o" --gate "$DUAL/irq-switch.o" \
        --entry "$DUAL/user-frame.o" "$@"
}
run_profile rejoin --output build/rejoin-previous --repeats 1
run_profile rejoin --output build/rejoin-previous --repeats 1 --replay
run_profile rejoin --output validation/x86-smp-user-rejoin-20261226 --replay
run_profile fair --output build/user-fair
run_profile fair --output build/user-fair --replay --pack build/user-fair-pack
run_profile fair --output validation/x86-smp-user-fair-20261226 --replay
~~~
