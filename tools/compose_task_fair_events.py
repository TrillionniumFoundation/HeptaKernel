#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reuse the group migration checks when changing a task's runnable state."""
from hashlib import sha256
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import compose_task_fair_move as relocation

SOURCE = relocation.tree.single.ROOT/'src/task_fair_events_v1.inc.hepta'
WAIT = relocation.tree.single.ROOT/'src/task_fair_wait_v1.inc.hepta'
MOVE = 'fe668deaec62627d02babdaba152d4da012187170fc7f6a82dd949e1ef9f8547'


def compose(fair, groups, move, events, wait):
    program = relocation.compose(fair, groups, move)
    if sha256(program).hexdigest() != MOVE:
        raise ValueError('task migration implementation drift')
    common = program[:program.index(b'fn native_fair_move_v1(')]
    return common.replace(b'exports(native_fair_move_v1,native_fair_set_group_v1)',
                          b'exports(native_fair_child_v1,native_fair_event_v1,'
                          b'native_fair_wait_pick_v1,native_fair_wait_step_v1)')+events+wait


def program():
    tree = relocation.tree
    return compose(tree.single.FAIR.read_bytes(), tree.GROUPS.read_bytes(),
                   relocation.SOURCE.read_bytes(), SOURCE.read_bytes(), WAIT.read_bytes())


if __name__ == '__main__':
    sys.stdout.buffer.write(program())
