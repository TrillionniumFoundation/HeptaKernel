#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind sleep and wake placement to the verified weighted-mean implementation."""
from hashlib import sha256
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import compose_task_fair_eligible as queue

SOURCE = queue.ROOT/'src/task_fair_lag_v1.inc.hepta'
ELIGIBLE = 'ba2447d4bace5f78092ab3a59a4d79d35932abd197fb1deb7ea4a4766d8be9b4'


def compose(fair, eligible, lag):
    program = queue.compose(fair, eligible)
    if sha256(program).hexdigest() != ELIGIBLE:
        raise ValueError('weighted-mean implementation drift')
    common = program[:program.index(b'fn native_fair_choose_v1(')]
    return common.replace(b'exports(native_fair_choose_v1)',
                          b'exports(native_fair_sleep_v1,native_fair_wake_v1)')+lag


if __name__ == '__main__':
    sys.stdout.buffer.write(compose(queue.FAIR.read_bytes(), queue.QUEUE.read_bytes(), SOURCE.read_bytes()))
