#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reuse the frozen HIA nice table and byte accessors for a fair queue."""
from hashlib import sha256
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
FAIR = ROOT/'src/task_fair_vruntime_v1.hepta'
QUEUE = ROOT/'src/task_fair_eligible_v1.inc.hepta'
FAIR_SHA = '360477c12ad07aab7148d84c081fe7e04559cbb935b28a86ec4a467c000a327d'


def compose(fair, queue):
    if sha256(fair).hexdigest() != FAIR_SHA:
        raise ValueError('fair accounting source drift')
    header = fair.splitlines(keepends=True)[0]
    weight = fair[fair.index(b'fn native_fair_weight_v1('):fair.index(b'fn native_fair_charge_v1(')]
    access = fair[fair.index(b'fn fair_get64('):]
    return header+b'exports(native_fair_choose_v1)\n'+weight+access+queue


if __name__ == '__main__':
    sys.stdout.buffer.write(compose(FAIR.read_bytes(), QUEUE.read_bytes()))
