#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Require the exact refusal, tag, halt state and retained ownership."""
import argparse
from copy import deepcopy
from pathlib import Path
import re
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_x86_owner_quarantine_qemu import bind, EXPECTED, physical, require, strict_json


def changed_register(block, name):
    changed, count = re.subn(r'\b' + name + r'=([0-9a-f]{16})',
        lambda hit: name + '=%016x' % (int(hit[1], 16) ^ (1 << 32)), block, count=1)
    require(count == 1, 'missing refusal register ' + name)
    return changed


def controls(folder, mode, board, driver, built):
    names = built['binding']['symbols']
    machine = strict_json((folder / board / 'machine.json').read_bytes())
    snapshot, = machine['snapshots']
    raw = driver.read(machine['hardware'])
    physical(driver, built, mode, snapshot, raw)
    actual = driver.read(snapshot['dumps'][1]['file'])
    rejected = 0

    def reject(sample, trace):
        nonlocal rejected
        try:
            physical(driver, built, mode, sample, trace)
        except ValueError:
            rejected += 1
            return
        raise ValueError('accepted changed quarantine evidence for ' + mode)

    for field in ('RSP', 'RAX', 'RIP', 'R12'):
        copy = deepcopy(snapshot)
        copy['cpu_text'] = changed_register(copy['cpu_text'], field)
        reject(copy, raw)
    text = raw.decode()
    event, argument = {
        'selection': ('hia_owner_record_selected', 'RDX'),
        'eoi': ('hia_owner_record_eoi', 'RDX'),
        'recapture': ('hia_owner_deferred_observe', 'RDX'),
        'release': ('owner_terminal_release', 'RSI'),
        'job0': ('hia_owner_job_contract', 'RCX'),
        'job1': ('hia_owner_job_contract', 'RCX'),
    }[mode]
    rows = list(driver.evidence.TRACE.finditer(text))
    for key, fields in ((event, (argument,)), ('owner_lease_quarantine', ('RSP',)),
                        ('hia_owner_quarantine', ('RDI', 'RSI', 'RSP', 'RBP')),
                        ('owner_lease_quarantine_halt', ('RAX', 'RSP', 'R15'))):
        index = max(i for i, row in enumerate(rows) if int(row[3], 16) == names[key])
        start = rows[index].end()
        end = rows[index+1].start() if index+1 < len(rows) else len(text)
        for field in fields:
            altered = changed_register(text[start:end], field)
            reject(snapshot, (text[:start] + altered + text[end:]).encode())
    reject(snapshot, text[:rows[-1].start()].encode())
    reject(snapshot, raw + text[rows[-1].start():].encode())
    with tempfile.TemporaryDirectory() as temp:
        dest = Path(temp) / 'copy.bin'
        fields = ('owner_lease_phase', 'owner_lease_failure_phase', 'owner_refusal_sp', 'owner_refusal_source',
                  'owner_epoch', 'owner_lease_held', 'owner_eoi_completed', 'eoi_status', 'owner_lease_last_result',
                  'owner_live_phase', 'irq_dispatch_slot', 'task0_frame', 'task1_frame')
        for key in fields:
            data = bytearray(actual)
            data[names[key] - names['__bss_start'] + 4] ^= 1
            dest.write_bytes(data)
            copy = deepcopy(snapshot)
            copy['dumps'][1]['file'] = driver.identity(dest)
            reject(copy, raw)
    return board, mode, rejected


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    path = parser.parse_args().output.resolve()
    for mode in EXPECTED:
        driver, built = bind(path / mode, mode)
        for machine in ('pc', 'q35'):
            print(controls(path / mode, mode, machine, driver, built))
