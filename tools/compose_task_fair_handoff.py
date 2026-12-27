#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build the bounded pair handoff with the established byte helpers."""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import compose_task_fair_eligible as single

SOURCE = single.ROOT/'src/task_fair_handoff_v1.inc.hepta'


def compose(fair, fragment):
    return single.compose(fair, fragment).replace(
        b'exports(native_fair_choose_v1)', b'exports(native_fair_handoff_v1)')


if __name__ == '__main__':
    sys.stdout.buffer.write(compose(single.FAIR.read_bytes(), SOURCE.read_bytes()))
