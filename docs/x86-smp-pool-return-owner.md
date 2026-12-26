# Repeated HIA return claims with bounded idle retries

Four live tasks share the [two concurrent queues](x86-smp-pool-dual-queue.md).
Each task now waits twice and enters the switch primitive three times per
lease. A worker can finish both waits on one task before its other task
first resumes. The scheduler preserves that other task's register set,
nested locals and saved SP throughout.

## Recovering the active lease

The [controller operation](../src/x86_pool_return_owner_v1.inc.hepta)
takes the pool, byte count, CPU, current wait ticket and controller stack
witness. It reuses the [one-shot receipt checks](x86-smp-pool-return-claim.md),
compares the saved pointer with the read-only stack inspection and reads
the active lease. The same receipt must still be present on return. A
failed check returns zero. Only the separate claim operation can consume
the receipt and yield a stack for execution.

The [guest observer](../tests/fixtures/x86_pool_return_owner/observe.inc.c)
does not reopen a completion epoch on the second wait. It checks the
original lease and advances the wait generation. It also submits an old
ticket and a changed lease during each second registration. The release
guard requires the last acknowledged generation before retirement.

The two timer/worker pairs start in different phases. For two assigned
slots A and B the test uses these first and second delays, in local ticks.

| Phase | A waits | B waits | Preposted completion |
| --- | --- | --- | --- |
| 0 | 3, 3 | 1, 1 | None |
| 1 | 1, 3 | 3, 3 | Second wait on A |
| 2 | 2, 2 | 2, 2 | None |
| 3 | 3, 2 | 3, 2 | First wait on A |

## Bounded interrupt wait and diagnostic ownership

An independent Q35 run of the previous single-claim profile ended during
its first delivery. The log recorded vectors 0x30, 0x33 and 0x30 with no
worker IPI. An AP2 report contained the idle wait failure. Simultaneous
reporters produced an invalid 472,703-byte stream. That run remains a
refusal. The observation does not establish why the IPI was late.

The [new idle loop](../src/x86_pool_bounded_idle_v1.inc.hepta) starts
with one probe, then allows up to eight windows of ten million polls.
It retries only while the observed count equals the prior count. It
leaves interrupts enabled between windows and checks the counter again
after disabling interrupts, closing the final poll race. Each CPU stores
the probe plus windows used and a complementary per-round check word.
The [first-failure operation](../src/x86_pool_first_failure_v1.hepta)
elects a single reporter with an atomic compare-exchange on a dedicated
aligned word. Its address is supplied by the trusted guest harness.
Other failing CPUs park until the elected reporter exits the guest.

The [missing-IPI control](../tests/test_x86_smp_pool_idle_refusal.py)
links the same HIA objects. Both workers enter the idle operation while
neither timer starts. The verifier requires a single 269,120-byte
diagnostic, no guest deliveries, a worker as the first reporter, error
691, all eight windows exhausted on that worker, intact descriptors and
no task dispatch. The other worker may finish during the serial dump.
The control accepts only the ordered prefix of its counter writes and
the known refusal code or zero. One PC and one Q35 cold run
each recorded one AP1 refusal after the full eight windows. Both
captures passed replay and 16 modified records were rejected. These
runs count only as refusal tests.

## Measurements

The [host harness](../tests/test_x86_pool_return_owner.py) verified
199 owner lookups and claims over ten lifetimes, including 189 repeat
submissions and one lifetime with 64 waits. All 2,189 rejected operations
preserved the full allocation. Sixteen four-thread report races selected
one reporter each.

Three PC and three Q35 MTTCG boots of the [normal guest](../tests/test_x86_smp_pool_return_owner.py)
recorded 288 active lease lookups, 288 return claims, 144 repeat waits,
864 switches and 144 confirmed stack releases. The captures contained
84 consecutive wins by one task, 402 timer deliveries, 114 rearms,
288 IPIs and 42 post-release changes of owning CPU. All 576 idle windows
were first full windows. No normal boot needed a second full window.
The six runs cannot establish that a larger budget prevents all future
timeouts. Raw and packed replay verified all six captures. The verifier
rejected 67,404 modified captures and logs.

| Path | Bound in bytes | Bytes left above guard |
| --- | ---: | ---: |
| Worker submission | 13,896 | 51,512 |
| IRQ on any of four CPUs | 17,656 | 47,752 |
| Worker claim and owner lookup | 8,760 | 56,648 |
| Early retirement probe | 7,976 | 57,432 |
| Deepest sampled task suspension | 968 | 15,288 |

The four suspension depths are 440, 616, 792 and 968 bytes. The
[composer](../tools/compose_x86_pool_return_owner.py) keeps the original
dispatch, publication and release guards. This profile remains bounded
to fixed CPU pairs, cooperative stacks and idle-time interrupt delivery.

## Reproduction

~~~sh
python3 -IB tests/test_x86_pool_return_owner.py --compiler "$K"
function check_pool_owner() {
    local suite="$1"
    shift
    python3 -IB "tests/test_x86_smp_pool_${suite}.py" --compiler "$K" \
        --switch-object "$SWITCH" --gate "$CLOCK/clock-entry.o" --qemu "$QEMU" "$@"
}
check_pool_owner return_owner --output build/pool-owner-fresh
check_pool_owner return_owner --output build/pool-owner-fresh --replay --pack build/pool-owner-pack
check_pool_owner return_owner --output validation/x86-smp-pool-return-owner-20261226 --replay
check_pool_owner idle_refusal --output build/idle-refusal
check_pool_owner idle_refusal --output validation/x86-smp-pool-idle-refusal-20261226 --replay
~~~
