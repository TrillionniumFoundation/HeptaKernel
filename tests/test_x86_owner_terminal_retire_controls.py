#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Semantic checks on changed copies of an existing terminal run. No new guest."""
import argparse
from copy import deepcopy
from pathlib import Path
import re
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_x86_owner_terminal_retire_qemu import bind, physical, require, strict_json


def controls(folder):
    driver, built = bind(folder)
    names = built['binding']['symbols']
    machine = strict_json((folder / 'pc/machine.json').read_bytes())
    snapshot, = machine['snapshots']
    raw = driver.read(machine['hardware'])
    physical(driver, built, snapshot, raw)
    rejected = 0

    def reject(sample, trace):
        nonlocal rejected
        try:
            physical(driver, built, sample, trace)
        except ValueError:
            rejected += 1
            return
        raise ValueError('altered terminal evidence accepted')

    traces = list(driver.evidence.TRACE.finditer(raw.decode()))
    for key, register in (
        ('owner_terminal_leave', 'RSP'), ('owner_terminal_control', 'RSP'),
        ('f5', 'RDX'), ('owner_terminal_stopped', 'RAX'),
        ('hia_owner_terminal_quiet', 'RDI'), ('owner_terminal_quiet', 'RAX'),
        ('hia_owner_terminal_retire', 'RDX'), ('owner_terminal_retired', 'RAX'),
        ('hia_owner_lease_step', 'RDX'), ('owner_terminal_released', 'RAX'),
    ):
        row = next(item for item in reversed(traces) if int(item[3], 16) == names[key])
        text = raw.decode()
        changed, count = re.subn(r'\b' + register + r'=([0-9a-f]{16})',
                                 lambda m: register + '=%016x' % (int(m[1], 16) ^ 2**32),
                                 text[row.end():], count=1)
        require(count == 1, 'missing mutation field')
        reject(snapshot, (text[:row.end()] + changed).encode())
    with tempfile.TemporaryDirectory() as temp:
        dest = Path(temp) / 'changed.bin'
        original = driver.read(snapshot['dumps'][1]['file'])
        for key, delta in (
            ('owner_epoch', 0), ('owner_lease_held', 0), ('owner_lease_phase', 0),
            ('owner_registration', 0), ('owner_lease_failure_phase', 0),
            ('task0_frame', 0), ('task1_frame', 0), ('irq_dispatch_slot', 0),
            ('task0_stack_top', -40), ('task1_stack_top', -160),
            ('task0_stack', 0), ('task1_stack_top', 0),
        ):
            data = bytearray(original)
            data[names[key] + delta - names['__bss_start']] ^= 1
            dest.write_bytes(data)
            sample = deepcopy(snapshot)
            sample['dumps'][1]['file'] = driver.identity(dest)
            reject(sample, raw)
    print(f'PASS: {rejected} changed evidence copies rejected, zero fresh boots')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    controls(parser.parse_args().output.resolve())
