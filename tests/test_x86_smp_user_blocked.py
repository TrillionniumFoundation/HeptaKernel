#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Commit a timed sleep to the HIA ready table before both CPL3 migrations."""
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent/'tools'))
import compose_x86_smp_user_blocked as blocked
import test_x86_smp_user_service as prior
import x86_smp_user_policy_profile as policy
from test_x86_smp_stack_pool import require

NAME = 'blocked_user'
SCOPE = 'AP-local ready ticket sleep and wake before CPL3 and kernel migrations'
START, EXTRA = prior.START, prior.EXTRA
BASELINE = prior.IMAGE
FRAMES = 22
IMAGE = '00242cb6783ba497ba5105a8ab8c41e2be037d1a7f4076b1aa1400d585cc3b69'
PROGRAM = {
    1: '044150da0151b0d969d023c0cd2f89c35a370ff34f4e2b566782280c9c6f884a',
    2: 'b8c63ff6f507027ac0f3e5cfb9e200c34808628872dbaecc760c7dce8b843ba7',
}
OBJECT = {
    1: '8b1aaee4efc95e40454e90bcb8ed3756f586040f930a779ee850f05fe39b0835',
    2: 'd77c204abca84e05630696f69519b6d82628615cab313b84ae0a335a84520a6a',
}
CALLBACK = {1: 0x1589ef, 2: 0x1689ef}
TRACE = prior.ServiceTrace(prior.PATHS, CALLBACK)
migration = prior.prior


def inputs(root, switch, clock, gate, entry):
    return prior.inputs(root, switch, clock, gate, entry)+[blocked.SOURCE]


def compose(cpu, sources):
    return blocked.compose(cpu, *sources[-9:-5], *sources[-3:], CALLBACK[cpu])


def build(work, compiler, sources):
    return policy.build(work, compiler, sources, sys.modules[__name__])


def check(raw, negative):
    timed = migration.timed
    first = migration.kernel.check(raw[:timed.START], negative)
    actual = raw[timed.START:START]
    expected = bytearray(b''.join(prior.PATHS[cpu][1] for cpu in (1, 2)))
    for cpu in (1, 2):
        marked = 0x2000101 | ((cpu+1) << 16)
        words = [marked]+[0x2000101]*5+[0x2000100]
        struct.pack_into('<7Q', expected, (cpu-1)*2048+1672, *words)
    require(actual == expected, 'ready ticket, timed wait or service mismatch')
    expected_kernel, counts = migration.reference()
    require(raw[START:] == expected_kernel, 'migrated kernel task evidence')
    altered = changed = 0
    if negative:
        altered = migration.release.scrub_controls(actual, bytes(expected))
        changed = migration.release.scrub_controls(raw[START:], expected_kernel)
    return dict(ap_timed_mutations_refused=altered, ap_service_grants=TRACE.interrupts,
                ap_wait_overrides=sum(t[2] for t in prior.PATHS.values()),
                ap_continuations=TRACE.interrupts-128, ap_nice_zero=prior.A[1]+prior.B[2],
                ap_nice_ten=prior.A[2]+prior.B[1], ap_sleep_arms=2, ap_timer_wakes=2,
                ap_after_wake_service=2, ap_ready_sleeps=2, ap_ready_wakes=2,
                ap_wrong_wake_refusals=12, ap_blocked_claim_refusals=12,
                ap_invalid_prepares=4, ap_duplicate_wake_refusals=2,
                ap_peer_moves=4, ap_peer_refused=8, ap_peer_remote_samples=sum(TRACE.service.values()),
                migration_mutations_refused=changed, **counts, **first)


if __name__ == '__main__':
    migration.campaign.main(sys.modules[__name__])
