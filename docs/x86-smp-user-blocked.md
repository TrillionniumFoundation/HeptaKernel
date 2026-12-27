# Timed CPL3 sleep in the HIA ready table

The [blocked guest](../tests/test_x86_smp_user_blocked.py) extends
the [migrating service profile](x86-smp-user-service.md). It backs
the existing timer eligibility delay with an actual sleeping ready
word. The task cannot be claimed until the AP timer wakes it.

## Ready transitions

The first timer interrupt on each AP records the policy decision
to suspend A. [HIA](../src/x86_smp_user_blocked_v1.inc.hepta)
prepares bit 0 of A's ready word under its current ticket. The
[callback](../tools/compose_x86_smp_user_blocked.py) then commits
the original, unmarked owner ticket. This releases the owner while
preserving the sleep flag and the task generation. The first pilot
attempt passed the marked word to commit and was refused at the
first callback. The corrected composition reconstructs the original
ticket for this first release only.

| Local timer sample | Ready operation and witness |
| --- | --- |
| 1 | Prepare the held ticket. AP1 observes 0x2020101 and AP2 observes 0x2030101. |
| 2 through 6 | Both APs observe an ownerless, sleeping 0x2000101 in their own A slots. |
| 7 | Verify 0x2000101 again, wake once with mask 1, then observe 0x2000100. |
| 8 on AP1, 11 on AP2 | The first post-wake A timer samples show actual resumed user execution. |

At samples 2 through 7, the CPU first issues a wake with mask 2,
then calls the full [ready selector](../src/x86_ready_set_v1.hepta).
A is sleeping and B is already owned. Both calls must return zero
and the sleeping ticket must remain identical. At expiry a single
mask-1 wake succeeds. A second attempt must return zero. This is a
kernel policy sleep initiated by the first AP timer event. There is
no sleep system call, timer cancellation or general wait queue here.

## Verification

The history contains seven extra 64-bit ticket values per AP,
starting at byte 1,672. The [image builder](../tests/x86_smp_user_policy_profile.py)
rebuilds the previous guest, verifies the HIA source and object
identities, and checks every unchanged text section. The only
startup changes are the four pointers to the two AP bodies.

Three PC and three Q35 boots, plus raw and packed replay, checked
12 committed sleeps, 12 actual ready wakes, 12 user returns and
180 negative calls. The latter comprise 24 stale or duplicate
preparations, 72 wrong-mask wakes, 72 unsuccessful dispatches
while blocked and 12 duplicate correct-mask wakes. All six launches
also cover 1,476 user timer samples, 24 user transfers, 96 samples
on remote APs, the 24 user retirements and the following kernel
migrations. Each observation remains 640,496 bytes. The callback
stack bound reaches 10,024 bytes with 55,512 bytes remaining.

## Reproduction

Use the same pinned inputs as the [service guest](x86-smp-user-service.md).

~~~sh
export HIA_DISJOINT
function run_blocked() {
    python3 -IB tests/test_x86_smp_user_blocked.py \
        --compiler "$K" --qemu "$QEMU" --switch-object "$TASK/switch-task.o" \
        --clock-gate "$CLOCK/clock-entry.o" --gate "$DUAL/irq-switch.o" \
        --entry "$DUAL/user-frame.o" "$@"
}
run_blocked --output build/user-blocked
run_blocked --output build/user-blocked --replay --pack build/user-blocked-pack
run_blocked --output validation/x86-smp-user-blocked-20261226 --replay
~~~
