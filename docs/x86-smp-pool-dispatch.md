# Combined HIA dispatch on competing stack slots

This [guest runner](../tests/test_x86_smp_pool_dispatch.py) links the
[three HIA dispatch operations](x86-pool-dispatch-v1.md) into the
[four-CPU pool workload](x86-smp-stack-pool.md). It reuses the earlier
bootstrap, admission, barriers, slot geometry, task body, register
observers, peer confirmations and independent capture model.

The [controller fragment](../tests/fixtures/x86_pool_dispatch/dispatch.inc.c)
replaces the dispatch loop in a hash-checked copy of the earlier
observer. The executable links the pool, combined dispatch, admission
and context switch objects. It has no independent ready, selector or
stack update objects. Their HIA code runs within the dispatch object.
The controller still supplies the task entry point, workload and
observations.

The first ticket is the reservation lease. Dispatch returns the
incoming SP. After the first yield, the controller records that SP
and the actual suspended SP in consecutive local words. HIA saves
the latter, relinquishes the current ready claim and returns the
next ticket. That exact result drives the next dispatch. At the
terminal yield HIA retires the claim and publishes the owner receipt
in a single exported call. The paired controller verifies the receipt
before reclamation.

Each execution also checks refusals for stale and duplicate dispatch,
idle retirement, an incorrect previous SP, repeated suspension, stale
and duplicate retirement and re-entry after retirement. The capture
stores the generation from successful suspension, the exact terminal
receipt, and a success bit derived from each expected return. A
failed assertion records its line and prevents a passing capture.

## Evidence

Ten fresh PC and Q35 boots ran four controllers with two slots over
24 rounds. There were 432 reservations, 528 denials, 24 cancellations,
408 retirements and 408 releases. The paired controllers rejected
368 earlier-lifetime reclaim requests. Reserving CPUs changed 338
times in this run. Competition makes the winner distribution variable.

The original pool model verified all 1,632 context switches, including
the six callee-saved registers, linked return PCs, stack locals, slot
peaks and final scrubs. The four suspended task depths remained 424,
616, 808 and 1,000 bytes, leaving at least 15,256 bytes above the
low canary at each suspension. The controller execution frame grew
from 144 to 176 bytes. The verifier also rejected 76,365 altered
captures. Both uncompressed and packed replay rebuild the images.

~~~sh
function check_pool_dispatch_guest() {
    python3 -IB tests/test_x86_smp_pool_dispatch.py --compiler "$K" \
        --switch-object "$SWITCH" --qemu "$QEMU" "$@"
}
check_pool_dispatch_guest --output build/dispatch-fresh
check_pool_dispatch_guest --output build/dispatch-fresh --replay --pack build/dispatch-pack
check_pool_dispatch_guest --output validation/x86-smp-pool-dispatch-20261226 --replay
~~~

The three images exercise contention, reservation cancellation and
generation exhaustion. The retained-stack fingerprint is specific to
the earlier image and its separate campaign. Execution here uses
cooperative calls with interrupts disabled, one active controller
per slot and no asynchronous references. Default runtime behavior and
Linux acceptance remain unchanged.
