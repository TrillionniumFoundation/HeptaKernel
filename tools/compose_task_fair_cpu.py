#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reuse the pinned group record and weighted statistics functions."""
from hashlib import sha256
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import compose_task_fair_groups as tree

SOURCE = tree.single.ROOT/'src/task_fair_cpu_v1.inc.hepta'
GROUPS = '1abb836de29103f6d1746dff5dabcdbca34fd9574548265446a6ec15d23d6c8c'


def compose(fair, groups, cpu):
    program = tree.compose(fair, groups)
    if sha256(program).hexdigest() != GROUPS:
        raise ValueError('two-level scheduling implementation drift')
    common = program[:program.index(b'fn native_fair_groups_v1(')]
    return common.replace(b'exports(native_fair_groups_v1)',
                          b'exports(native_fair_place_v1,native_fair_cpu_v1)')+cpu


if __name__ == '__main__':
    sys.stdout.buffer.write(compose(tree.single.FAIR.read_bytes(), tree.GROUPS.read_bytes(),
                                    SOURCE.read_bytes()))
