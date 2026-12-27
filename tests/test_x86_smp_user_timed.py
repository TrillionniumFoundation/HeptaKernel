#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Suspend the first CPL3 task on each AP until local timer delivery seven."""
from fractions import Fraction
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import test_x86_smp_user_weighted as prior
import test_x86_smp_user_fair as cooperative
import test_x86_smp_user_release as release
from test_x86_smp_stack_pool import require

SOURCE = HERE.parent/'src/x86_smp_user_timed_v1.inc.hepta'
NAME = 'timed_user'
SCOPE = 'Per-AP timer wait and return to weighted selection before user retirement'
BASELINE = prior.IMAGE
POLICY = prior.POLICY
START, EXTRA = prior.START, prior.EXTRA
CALLBACK = {1: 0x187bf4, 2: 0x18dbf4}
PROGRAM = {
    1: 'ffdea5a49445738a03f947d69dfbbf1a1a4441e5444c065c180a8149cb526639',
    2: '5c46cce2c92eae4c4ba51dee9da29e169e225be4ffcfc98819109af30d78cc08',
}
OBJECT = {
    1: '521f12d0c0293451ae694ea247df87718df9a1d7c15f96acc0f30003d9e89107',
    2: 'c8b6c569bfd39ef96c6b280fe9a3156c76df56877e8cb6f6f3f9e921a5f1033e',
}
IMAGE = '00783dc16c3c3aad2f8dd2006d40f4a90ccd190e12325fad0066bc9cc7f93ed0'


def inputs(root, switch, clock, gate, entry):
    return prior.inputs(root, switch, clock, gate, entry)[:-1]+[SOURCE]


def build(work, compiler, sources):
    return prior.build_profile(work, compiler, sources, sys.modules[__name__])


def schedule(cpu):
    weights = (1024, 110) if cpu == 1 else (110, 1024)
    service = [0, 0]
    waits = [0, 0]
    switches = forced = current = deadline = 0
    slots, records = [], []
    while switches < 64:
        slots.append(current)
        now = len(slots)
        service[current] += 1
        waits[current] = 0
        other = 1-current
        if not deadline:
            waits[other] += 1
        waking = deadline == now
        if now == 1:
            require(current == 0, 'first job')
            deadline = now+6
        if waking:
            deadline = 0
        available = [1] if deadline else [0, 1]
        scores = [Fraction(1024*t, w) for t, w in zip(service, weights)]
        centre = (sum(scores[i]*weights[i] for i in available)/
                  sum(weights[i] for i in available))
        due = [(scores[i]+Fraction(1024, weights[i]), i)
               for i in available if scores[i] <= centre]
        selected = min(due)[1]
        change = other in available and waits[other] >= 3 and selected != other
        if change:
            selected = other
            forced += 1
        switches += int(selected != current)
        current = selected
        records.append(struct.pack('<BBBBI', *service, waits[1-current], switches,
                                   change | (deadline << 1) | (waking << 9)))
        require(len(slots) <= 160, 'service overflow')
    require(service == ([94, 37] if cpu == 1 else [32, 102]), 'timed service ratio')
    require(slots[:7] == [0]+[1]*6 and slots.index(0, 1) == (7 if cpu == 1 else 10),
            'wakeup versus service')
    return slots, (records[-1]+b''.join(records)).ljust(2048, b'\0'), forced


PATHS = {cpu: schedule(cpu) for cpu in (1, 2)}
TRACE = prior.trace.APTrace(PATHS, CALLBACK)


def check(raw, negative):
    before = cooperative.check(raw[:START], negative)
    actual = raw[START:]
    expected = b''.join(PATHS[cpu][1] for cpu in (1, 2))
    require(actual == expected, 'timed AP dispatch log')
    altered = release.scrub_controls(actual, expected) if negative else 0
    return dict(ap_timed_mutations_refused=altered, ap_service_grants=TRACE.interrupts,
                ap_wait_overrides=sum(t[2] for t in PATHS.values()),
                ap_continuations=TRACE.interrupts-128, ap_nice_zero=196,
                ap_nice_ten=69, ap_sleep_arms=2, ap_timer_wakes=2, ap_after_wake_service=2,
                **before)


if __name__ == '__main__':
    prior.campaign.main(sys.modules[__name__])
