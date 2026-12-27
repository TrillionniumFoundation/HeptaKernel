#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Wake the remote AP's blocked ready ticket on the seventh LAPIC event."""
from pathlib import Path
import re
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent/'tools'))
import compose_x86_smp_user_remote_wake as remote
import test_x86_smp_user_blocked as prior
import x86_smp_user_policy_profile as policy
from test_x86_smp_stack_pool import require

NAME = 'remote_wake'
SCOPE = 'Reciprocal AP timer wakes on blocked ready tickets before both migration phases'
START, EXTRA = prior.START, prior.EXTRA
BASELINE = prior.IMAGE
FRAMES = 24
IMAGE = 'a2dc90ac55872ad8f877f555ffcbe9216b6a963aa4b534b2c319f254018d78e9'
PROGRAM = {
    1: 'd70c460e3af9a6c24c967f8c0a33250b716c5fe22c050c5143ae7065e01f29b8',
    2: '428d60ce7960db680070f53c0a496f8b8795f54653e1c5116bc1baff143d36f1',
}
OBJECT = {
    1: 'abf1d2105b13eb9edf45d7b69479b2fc6ac67d22d0b1c6a3584825e275226442',
    2: '611f9e8b5fd982906551c1bbdd799c7d0426d44d0cea89fad356b525da6a1b86',
}
CALLBACK = {1: 0x159a94, 2: 0x169a94}
service = prior.prior
migration = prior.migration


class RemoteTrace(service.ServiceTrace):
    def parse(self, log, positive):
        frames, stats = super().parse(log, positive)
        # Both CPUs have to reach the wake interrupt before either
        # one can return to an A task. Preserve global event order.
        arrivals = {cpu: [] for cpu in (1, 2)}
        for number, vector in re.findall(rb'^ *(\d+): v=(31|32) ', self.terminal_order(log), re.M):
            arrivals[int(vector, 16)-48].append(int(number))
        due = [series[6] for series in arrivals.values()]
        first = [arrivals[cpu][self.paths[cpu][0].index(0, 1)] for cpu in (1, 2)]
        require(max(due) < min(first), 'A resumed before both timer observations')
        stats.update(remote_deadlines=due, first_resumed_a=first)
        return frames, stats


TRACE = RemoteTrace(service.PATHS, CALLBACK)


def inputs(root, switch, clock, gate, entry):
    return prior.inputs(root, switch, clock, gate, entry)+[remote.SOURCE]


def compose(cpu, sources):
    return remote.compose(cpu, *sources[-10:-6], *sources[-4:], CALLBACK[cpu])


def build(work, compiler, sources):
    return policy.build(work, compiler, sources, sys.modules[__name__])


def check(raw, negative):
    timed = migration.timed
    first = migration.kernel.check(raw[:timed.START], negative)
    actual = raw[timed.START:START]
    expected = bytearray(b''.join(service.PATHS[cpu][1] for cpu in (1, 2)))
    for cpu in (1, 2):
        marked = 0x2000101 | ((cpu+1) << 16)
        words = [marked]+[0x2000101]*5+[0x2000100]
        local = 0x500000+(cpu-1)*0x20000
        away = 0x500000+(2-cpu)*0x20000
        struct.pack_into('<9Q', expected, (cpu-1)*2048+1672, *words, local, away)
    require(actual == expected, 'ready ticket, timed wait or service mismatch')
    expected_kernel, counts = migration.reference()
    require(raw[START:] == expected_kernel, 'migrated kernel task evidence')
    altered = changed = 0
    if negative:
        altered = migration.release.scrub_controls(actual, bytes(expected))
        changed = migration.release.scrub_controls(raw[START:], expected_kernel)
    return dict(ap_timed_mutations_refused=altered, ap_service_grants=TRACE.interrupts,
                ap_wait_overrides=sum(t[2] for t in service.PATHS.values()),
                ap_continuations=TRACE.interrupts-128, ap_nice_zero=service.A[1]+service.B[2],
                ap_nice_ten=service.A[2]+service.B[1], ap_sleep_arms=2, ap_timer_wakes=2,
                ap_after_wake_service=2, ap_ready_sleeps=2, ap_ready_wakes=2,
                ap_wrong_wake_refusals=12, ap_blocked_claim_refusals=12,
                ap_invalid_prepares=4, ap_duplicate_wake_refusals=2,
                ap_remote_wakes=2, ap_refused_wake_routes=4,
                ap_peer_moves=4, ap_peer_refused=8, ap_peer_remote_samples=sum(TRACE.service.values()),
                migration_mutations_refused=changed, **counts, **first)


if __name__ == '__main__':
    migration.campaign.main(sys.modules[__name__])
