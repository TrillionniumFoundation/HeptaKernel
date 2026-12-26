#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise trace semantics on private copies of a retained positive IRQ run."""
import argparse
from pathlib import Path
import re
import shutil
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_x86_owner_deferred_observe_qemu import bind, check_irq_banners, protocol, require


def reject(function, *args):
    try:
        function(*args)
    except ValueError:
        return
    raise ValueError('copied control was accepted')


def controls(folder):
    driver, built = bind(folder, {'objdump': {'path': shutil.which('objdump')}})
    evidence = driver.evidence
    points = built['binding']['points']
    names = built['binding']['symbols']
    machine = protocol.strict_json((folder / 'pc/machine.json').read_bytes())
    snapshot = machine['snapshots'][-1]
    count = snapshot['observation']['generation']
    log = driver.read(machine['hardware_log']).decode()

    def read(text):
        check_irq_banners(evidence, text.encode(), count)
        return evidence.execution(text, points, names, snapshot['cpu'], count)

    positive = read(log)
    marker = 'Servicing hardware INT=0x51\n'
    reject(read, log.replace(marker, '', 1))
    reject(read, log.replace(marker, marker * 2, 1))
    reject(read, log.replace(marker, 'Servicing hardware INT=0x52\n', 1))
    reject(read, log.replace('v=51 e=0000', 'v=50 e=0000', 1))

    # Repeat the first real IRQ-switch TB as one stopped-before-execution
    # notification directly before the real retry and the next vector banner.
    switch = positive['cycles'][0]['boundaries'][-1]
    start = switch['log_offset']
    end = positive['hardware'][1]['log_offset']
    header = evidence.TRACE.match(log, start)
    require(header and switch['boundary'] == 'irq-switch' and log.startswith(marker, end),
            'missing switch/banner boundary')
    stop = f'Stopped execution of TB chain before {header[0].split()[2]} [{header[3]}] {header[6] or ""}\n'
    sample = log[:end] + stop + log[start:]
    retried = read(sample)
    require(len(retried['unexecuted_tb_notifications']) == len(positive['unexecuted_tb_notifications']) + 1,
            'stopped TB counted as a fresh execution')
    changed = re.sub(r'R13=([0-9a-f]+)', lambda m: 'R13=%016x' % (int(m[1], 16) ^ 1),
                     log[start:end], count=1)
    reject(read, log[:start] + changed + stop + log[start:])

    from test_x86_owner_deferred_observe_qemu import check_pair
    cycle = positive['cycles'][1]
    rows = {row['boundary']: row['cpu'] for row in cycle['boundaries']}
    before, after = rows['observe-enter'], rows['observe-return']
    frame = cycle['current_frame']
    check_pair(before, after, frame, names)
    for key in ('rdi', 'rsi', 'rdx', 'rcx', 'r8', 'rbp', 'rsp'):
        reject(check_pair, {**before, key: before[key] ^ 2**32}, after, frame, names)
    for key in ('rax', 'rbp', 'rsp', 'rbx', 'r12', 'r13', 'r14', 'r15'):
        reject(check_pair, before, {**after, key: after[key] ^ 2**32}, frame, names)
    print('PASS: stopped/retried switch, 20 negative controls, zero fresh guests')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True, help='existing successful guest folder')
    controls(parser.parse_args().output.resolve())
