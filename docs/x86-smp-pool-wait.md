# Guest wait, release and wake ordering

The [four-CPU guest](../tests/test_x86_smp_pool_wait.py) runs two
independent pairs. Each pair alternates stack owner and wake peer every
round for 24 rounds. Each new lifetime enters on its scrubbed 16 KiB
slot, yields through a nested call, prepares a class-specific wait,
resumes after the peer wake, and retires. The paired controller
acknowledges and reclaims before the following lifetime. The two peers
serve as signallers and reclaimers during their turn.

The [observer](../tests/fixtures/x86_pool_wait/wait.inc.c) calls the
[HIA wait object](x86-pool-wait-v1.md) from the regular controller
stack. Two intermediate barriers separate the published wait, the
signalling phase and the final resumption. The [round driver](../tests/fixtures/x86_pool_wait/rounds.inc.c)
synchronizes before each reservation and again before the paired
release. At the end each reclaimer captures its disjoint slot. The
bootstrap waits for all controller returns before dumping observations.

| Order | Owner action | Peer observation |
| --- | --- | --- |
| Wake first | Keep the held ready word through the signalling phase | The class clears while the owner tag remains |
| Commit first | Drop the CPU tag before the signalling phase | The parked wait becomes runnable |
| Concurrent | Commit between the same two barriers as the peer's wake | Either operation may finish first |

The signalling CPU reads the ready word just before and just after
the wake. During the concurrent case the CPU tag may disappear between
the two observations. It cannot reappear in that generation. Both
observations must use the exact expected generation and slot. The
wait class must be present before the signal and absent afterward.

## Evidence

Six fresh PC and Q35 boots ran 288 reservations and successful
resumptions, 288 retirements and releases and 1,152 actual switches.
There were 96 trials of each order. In the concurrent trials, the
peer observed a held CPU tag at both reads 81 times, an already
parked slot 12 times, and release between the reads three times.
The exact distribution varies. These observations bracket the wake
call and do not establish instruction-level interleaving.

The HIA operations also refused a wrong class, repeated signals,
stale signals from an earlier lifetime, premature resumption and
duplicate release. The model independently verifies the fixed
reservation sequence, all 96 rendezvous phases, stack guards, register
values, locals, exact suspension and selected pointers, final pool
and complete wait logs. The deepest sampled suspended frame remains
1,000 bytes below the top, leaving 15,256 bytes above the low canary.
The verifier rejected 25,453 altered captures, including a reversed
ownership transition and wrong wait class.

~~~sh
function check_pool_wait_guest() {
    python3 -IB tests/test_x86_smp_pool_wait.py --compiler "$K" \
        --switch-object "$SWITCH" --qemu "$QEMU" "$@"
}
check_pool_wait_guest --output build/wait-fresh
check_pool_wait_guest --output build/wait-fresh --replay --pack build/wait-pack
check_pool_wait_guest --output validation/x86-smp-pool-wait-20261226 --replay
~~~

Both replay formats rebuild and verify the image. The guest uses
trusted, fixed controller identities with interrupts disabled.
Signalling starts after wait publication. External event sources,
timeouts, cancellation and preemptive scheduling remain out of scope.
