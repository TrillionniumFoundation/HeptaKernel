#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reuse the verified nice constants and byte helpers for a two-level queue."""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import compose_task_fair_eligible as single

GROUPS = single.ROOT/'src/task_fair_groups_v1.inc.hepta'


def compose(fair, groups):
    return single.compose(fair, groups).replace(
        b'exports(native_fair_choose_v1)', b'exports(native_fair_groups_v1)')


if __name__ == '__main__':
    sys.stdout.buffer.write(compose(single.FAIR.read_bytes(), GROUPS.read_bytes()))
