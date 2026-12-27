#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Carry per-job B service and nice weights across two actual AP transfers."""
from fractions import Fraction
from pathlib import Path
import re
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent/'tools'))
import compose_x86_smp_user_service as service
import test_x86_smp_user_peer as peer
from x86_smp_peer_trace import PeerTrace
from x86_smp_weighted_trace import KERNEL_SIZE, compare, kernel
from test_x86_smp_stack_pool import digest, require, run, text_bytes

prior = peer.prior
NAME = 'service_user'
SCOPE = 'Timed CPL3 jobs preserve service and nice weights across two AP transfers'
START, EXTRA = prior.START, prior.EXTRA
BASELINE = peer.IMAGE
IMAGE = 'f9e8c070f65afbbaac8d5036271599d63fc344036c71039fe87a5da245091d4c'
PROGRAM = {
    1: 'a947275f4e8a8158c91f941fe8b69106bf47a5f425d1edc9a1931344273ae9fb',
    2: '2edce1bda8dcb2a757eaf2b6e0e2fccb891abc90e55a82b7e2417f0380531c42',
}
OBJECT = {
    1: '79620149955f907a2da3968534f3d79bb6caa55850cec334fbeeb6ad0725598c',
    2: '9190492613d9edb76d47cefea6aaac80c1407f6c05d65fbfa0d1c4861ecc7ebd',
}
CALLBACK = {1: 0x1577fb, 2: 0x1677fb}
handoff = prior.kernel.handoff


def inputs(root, switch, clock, gate, entry):
    return peer.inputs(root, switch, clock, gate, entry)+[service.SOURCE]


def service_stack(path):
    body = run('objdump', '-d', '-M', 'intel', '--no-show-raw-insn', path).decode()
    code = [(int(pc, 16), ' '.join(op.split())) for pc, op in
            re.findall(r'^ *([0-9a-f]+):\s+([^\n]+)', body, re.M)]
    roots = {label: int(addr, 16) for addr, label in re.findall(
        r'^([0-9a-f]+) <(f9|f10)>:', body, re.M)}
    frames, children = {}, {}
    for i, (offset, op) in enumerate(code):
        if op == 'push rbp':
            require(code[i+1][1] == 'mov rbp,rsp' and code[i+2][1].startswith('sub rsp,0x'),
                    'native prologue')
            fn = offset
            frames[fn] = int(code[i+2][1].split(',')[1], 16)+16
            children[fn] = []
        if op.startswith('call '):
            children[fn].append(int(op.split()[1], 16))
    require(len(frames) == 21 and body.count('cr3') == 4 and 'iret' not in body,
            'AP function inventory')

    def depth(fn, path=()):
        require(fn in frames and fn not in path, 'unbounded AP calls')
        return frames[fn]+max([8]+[depth(child, path+(fn,)) for child in children[fn]])

    entry, irq = depth(roots['f9']), depth(roots['f10'])
    bound = irq+160
    require(max(entry, bound) < 65536, 'AP stack bound')
    return dict(setup=entry, callback=irq, irq_bound=bound, irq_slack=65536-bound)


def build(work, compiler, sources):
    layout, symbols, sites, meta = peer.build(work, compiler, sources[:-1])
    controllers, mapped = [], {}
    for cpu in (1, 2):
        source = service.compose(cpu, *sources[-8:-4], *sources[-2:], CALLBACK[cpu])
        raw = run(compiler, input=source, env={'PATH': ''})
        require(digest(source) == PROGRAM[cpu] and digest(raw) == OBJECT[cpu] and
                raw == run(compiler, input=source, env={'PATH': ''}), 'service callback')
        obj = work/f'controller_service{cpu}.o'
        obj.write_bytes(raw)
        controllers.append(dict(cpu=cpu, program=digest(source), object_sha256=digest(raw),
                                **service_stack(obj)))
        mapped[cpu] = text_bytes(obj)
        run('objcopy', f'--prefix-symbols=ap{cpu}_', '--rename-section', f'.text=.ap{cpu}body',
            obj, work/f'body_service{cpu}.o')
    exe = work/'service_user.elf'
    run('ld', '-z', 'noexecstack', '-T', 'peer_user.ld', 'migrate.o',
        'peer0.o', 'peer1.o', 'peer2.o', 'peer3.o', 'final.o', 'choice.o',
        'pool.o', 'dispatch.o', 'failure.o', 'completion.o', 'timer.o', 'roster.o', 'sync.o',
        'vector.o', 'switch.o', 'body_service1.o', 'body_service2.o', 'ap_irq.o', 'ap_entry.o', 'ap_link.o',
        'roots.o', 'leave_code.o', 'wipe_code.o', 'join_code.o', 'linked_cpu.o',
        'linked_charge.o', 'linked_wait.o', 'handover.o', '-o', exe, cwd=work)
    require(not run('nm', '-u', exe), 'service image unresolved symbol')
    run('objcopy', '-O', 'elf32-i386', exe, work/NAME)
    section = handoff.section
    labels = {line[2]: int(line[0], 16) for line in
              map(str.split, run('nm', exe).decode().splitlines()) if len(line) == 3}
    for label in ('.text', '.rodata', '.ap_irq', '.ap_entry', '.user', '.ap_link',
                  '.roots', '.leave', '.wipe', '.return_task', '.join',
                  '.fair_cpu', '.fair_charge', '.fair_wait', '.fair_fixture', '.fair_handoff'):
        require(section(exe, label) == section(work/peer.NAME, label) == section(work/NAME, label),
                'unchanged section '+label)
    before = bytearray(section(work/peer.NAME, '.ap_start'))
    for cpu in (1, 2):
        name = f'.ap{cpu}body'
        require(section(exe, name) == section(work/NAME, name) == mapped[cpu], 'AP callback bytes')
        for table, function in (('startups', 'f9'), ('callbacks', 'f10')):
            struct.pack_into('<Q', before, labels[table]-0x180000+8*(cpu-1),
                             labels[f'ap{cpu}_'+function])
    require(before == section(exe, '.ap_start') == section(work/NAME, '.ap_start'), 'AP binding')
    meta['binding'].update(ap1_f10=CALLBACK[1], ap2_f10=CALLBACK[2])
    require(all(labels[k] == v for k, v in meta['binding'].items()), 'callback locations')
    meta['ap_controllers'] = controllers
    require(digest((work/NAME).read_bytes()) == IMAGE, 'service image')
    return layout, symbols, sites, meta


def schedules():
    # CPU-local service controls timer sample positions. B service and
    # nice belong to the migrating identity throughout both transfers.
    weight = {1: (1024, 110), 2: (110, 1024)}
    a_total = {1: 0, 2: 0}
    b_total = {1: 0, 2: 0}
    intervals = {1: [], 2: []}
    ledger = {1: [], 2: []}
    urgent = {1: 0, 2: 0}
    for start, stop in ((0, 8), (8, 24), (24, 64)):
        for cpu in (1, 2):
            slots, logs = intervals[cpu], ledger[cpu]
            owner = 3-cpu if start == 8 else cpu
            factors = weight[cpu][0], weight[owner][1]
            changes, current, due = start, 0, 0
            ages = [0, 0]
            while changes < stop:
                slots.append(current)
                n = len(slots)
                if current:
                    b_total[owner] += 1
                else:
                    a_total[cpu] += 1
                ages[current] = 0
                if not due:
                    ages[1-current] += 1
                waking = due == n
                if n == 1:
                    due = 7
                if waking:
                    due = 0
                allowed = [1] if due else [0, 1]
                counts = a_total[cpu], b_total[owner]
                scores = [Fraction(1024*t, w) for t, w in zip(counts, factors, strict=True)]
                mean = (sum(scores[i]*factors[i] for i in allowed)/sum(factors[i] for i in allowed))
                deadline = [(scores[i]+Fraction(1024, factors[i]), i)
                            for i in allowed if scores[i] <= mean]
                picked = min(deadline)[1]
                other = 1-current
                forced = other in allowed and ages[other] >= 3 and picked != other
                if forced:
                    picked = other
                    urgent[cpu] += 1
                changes += int(current != picked)
                current = picked
                meta = forced | due << 1 | waking << 9 | b_total[owner] << 10
                logs.append(struct.pack('<BBBBI', slots.count(0), slots.count(1),
                                        ages[1-current], changes, meta))
                require(n <= 160, 'record space')
            require(current == 0 and not due and not ages[1], 'B must be suspended and just served')
    paths = {}
    for cpu in (1, 2):
        slots, logs = intervals[cpu], ledger[cpu]
        block = bytearray((logs[-1]+b''.join(logs)).ljust(2048, b'\0'))
        struct.pack_into('<2Q', block, 1536, 0x5000200, 0xd000200)
        struct.pack_into('<Q', block, 1600, b_total[cpu])
        paths[cpu] = slots, bytes(block), urgent[cpu]
    return paths, a_total, b_total



class ServiceTrace(PeerTrace):
    """Adjust the late numbering control to the shorter user schedule."""
    def validate(self, raw, log, layout, symbols, sites, negative):
        prefix, trace = self.separate(log)
        tasks, altered = kernel.validate(raw[:KERNEL_SIZE], prefix, layout, symbols, sites, negative)
        expected, stats = self.expected_user(trace)
        compare(raw[KERNEL_SIZE:], expected)
        words = traces = 0
        if negative:
            words, traces = self.controls(raw[KERNEL_SIZE:], trace, expected, True)
            # The AP checker rebases the counters. Prove that the original
            # combined sequence remains mandatory across that boundary.
            late = 115+self.events-3
            corrupt = [
                log.replace(b'115: v=', b'114: v=', 1),
                log.replace(b'116: v=', b'117: v=', 1),
                log.replace(f'{late}: v='.encode(), f'{late+1}: v='.encode(), 1),
                log.replace(b'114: v=', b'114: ?=', 1),
                log[:len(prefix)]+b'v='+log[len(prefix):],
            ]
            for changed in corrupt:
                require(changed != log, 'trace mutation absent')
                try:
                    self.separate(changed)
                except ValueError:
                    traces += 1
                else:
                    raise ValueError('modified kernel/user boundary accepted')
        return tasks, stats, altered, words, traces


PATHS, A, B = schedules()
TRACE = ServiceTrace(PATHS, CALLBACK)
require(A == {1: 86, 2: 37} and B == {1: 37, 2: 86} and TRACE.interrupts == 246,
        'service split or timer horizon')


def check(raw, negative):
    timed = prior.timed
    first = prior.kernel.check(raw[:timed.START], negative)
    actual = raw[timed.START:START]
    expected = b''.join(PATHS[cpu][1] for cpu in (1, 2))
    require(actual == expected, 'service migration, receipt or scheduling error')
    expected_kernel, counts = prior.reference()
    require(raw[START:] == expected_kernel, 'migrated kernel task evidence')
    altered = changed = 0
    if negative:
        altered = prior.release.scrub_controls(actual, bytes(expected))
        changed = prior.release.scrub_controls(raw[START:], expected_kernel)
    return dict(ap_timed_mutations_refused=altered, ap_service_grants=TRACE.interrupts,
                ap_wait_overrides=sum(t[2] for t in PATHS.values()),
                ap_continuations=TRACE.interrupts-128, ap_nice_zero=A[1]+B[2],
                ap_nice_ten=A[2]+B[1], ap_sleep_arms=2, ap_timer_wakes=2, ap_after_wake_service=2,
                ap_peer_moves=4, ap_peer_refused=8, ap_peer_remote_samples=sum(TRACE.service.values()),
                migration_mutations_refused=changed, **counts, **first)


if __name__ == '__main__':
    prior.campaign.main(sys.modules[__name__])
