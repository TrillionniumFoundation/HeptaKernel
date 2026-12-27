#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Drain a coalesced worker notification on a halted AP without a second IPI."""
from pathlib import Path
import re
import struct
import sys
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent/'tools')]
import compose_x86_smp_idle_drain as idle
import test_x86_smp_idle_pair as parent_pair
import test_x86_smp_idle_worker as single
import test_x86_smp_user_migrate as prior
import x86_smp_user_policy_profile as policy
from test_x86_smp_stack_pool import digest, require, run, text_bytes
from test_x86_smp_user_handoff import section
from x86_smp_weighted_trace import APTrace

NAME = 'idle_drain'
SCOPE = 'Two AP timer senders can share one notification to an idle AP3'
START, EXTRA = prior.START+prior.EXTRA, 8448
BASELINE = parent_pair.IMAGE
IMAGE = 'f1780abbd3aca06844a6dfdd1c11d81ae6085002f797cea9e048bbe0c1fa06c0'
CALLBACK = {1: 0x158536, 2: 0x168547, 3: 0x17df78}
PROGRAM = {
    1: '7dae55edfe615026ce01c591cfa812409cd19d0f8e96383f5164e9cc3efbe785',
    2: 'a3615f128e2a17f57670ab2fe3099f5a8cc1d5250596d5588ee4b8e0ef64e6a4',
    3: '7b928b9a91014122ed8b52b845d76d1b260e31cffe15617214482aac052b1989',
}
OBJECT = {
    1: 'a3907bd868360d657cfa70045af07b5d050589d27c7bc34fbf7df630f7743b5c',
    2: '33d0705f67c4953df5b47196282a9d02c22b375756a3e6dd81062223fdac8590',
    3: '1d824724e977bc3643243991d8082c755dc383b628b3580d8f2f3e50f9f6a222',
}


def inputs(root, switch, clock, gate, entry):
    return parent_pair.inputs(root, switch, clock, gate, entry)+[
        idle.PENDING, idle.DRAIN, HERE/'fixtures/x86_smp_idle_pending.c']


def worker_stack(path):
    body = run('objdump', '-d', '-M', 'intel', '--no-show-raw-insn', path).decode()
    code = [(int(pc, 16), ' '.join(op.split())) for pc, op in
            re.findall(r'^ *([0-9a-f]+):\s+([^\n]+)', body, re.M)]
    roots = {label: int(addr, 16) for addr, label in re.findall(
        r'^([0-9a-f]+) <(f[0-4])>:', body, re.M)}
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
    require(len(frames) == 47 and body.count('cr3') == 0 and 'iret' not in body,
            'AP function inventory')

    def depth(fn, path=()):
        require(fn in frames and fn not in path, 'unbounded AP calls')
        return frames[fn]+max([8]+[depth(child, path+(fn,)) for child in children[fn]])

    depth_main = max(depth(roots[f'f{i}']) for i in (0, 1, 3, 4))
    depth_irq = depth(roots['f2'])
    bound = 16+max(depth_main, depth_irq+160)
    require(bound < 65536-128, 'AP3 stack guard')
    return dict(setup=depth_main, callback=depth_irq, peak=bound, slack=65536-128-bound)


def host_trial(work, compiler, pending, probe):
    source = b'hia-asm.v1 hepta.hia.program.kernel-tlb.v1 selfhost_elf\nexports(f23,f24,f60)\n'+pending
    raw = run(compiler, input=source, env={'PATH': ''})
    require(digest(raw) == 'aee1f2e4f5a0e750c25480812f89a423edaa6b2bc47b3a857e17911ea355e5c8',
            'notification host object')
    (work/'pending.o').write_bytes(raw)
    (work/'pending.c').write_bytes(probe)
    run('cc', '-std=c11', '-Wall', '-Wextra', '-Werror', '-O2', '-fno-pie', '-no-pie', '-pthread',
        '-Wl,-z,noexecstack', '-Wl,--section-start=.pending=0x5a0d70', 'pending.c', 'pending.o',
        '-o', 'host', cwd=work)
    require(run(work/'host') ==
            b'64 simultaneous sends, 64 release races, both publication orders\n', 'host race result')


def build(work, compiler, sources):
    pending, drain, probe = sources[-3:]
    host_trial(work, compiler, pending, probe)
    sources = sources[:-3]
    parent = sources[:-9]
    layout, symbols, sites, meta = parent_pair.build(work, compiler, sources)
    ready, user, timer, timed = parent[-6:-2]
    selector, update, ipi, wait, worker, dispatch, _, pair, fixture = sources[-9:]
    programs = [idle.compose(cpu, ready, user, timer, timed, wait, ipi, dispatch, CALLBACK[cpu], pending)
                for cpu in (1, 2)]
    programs.append(idle.worker(ready, selector, update, ipi, worker, pair, pending, drain))
    objects, controllers = [], []
    for cpu, data in enumerate(programs, 1):
        obj = work/f'controller_idle{cpu}.o'
        raw = run(compiler, input=data, env={'PATH': ''})
        require(digest(data) == PROGRAM[cpu] and digest(raw) == OBJECT[cpu]
                and raw == run(compiler, input=data, env={'PATH': ''}), 'idle callback')
        obj.write_bytes(raw)
        objects.append(obj)
        bound = worker_stack(obj) if cpu == 3 else policy.stack_bound(obj, 25)
        controllers.append(dict(cpu=cpu, program=digest(data), object_sha256=digest(raw), **bound))
    with patch.object(parent_pair, 'NAME', NAME):
        exe, labels = parent_pair.link(work, idle.harness(fixture), objects)
    for label in ('.text', '.rodata', '.ap_irq', '.ap_entry', '.user', '.ap_link', '.roots',
                  '.leave', '.wipe', '.return_task', '.join', '.fair_cpu', '.fair_charge',
                  '.fair_wait', '.fair_handoff'):
        require(section(exe, label) == section(work/prior.NAME, label) == section(work/NAME, label),
                'unchanged section '+label)
    for label, obj in zip(('.ap1body', '.ap2body', '.idle_body'), objects, strict=True):
        require(section(exe, label) == section(work/NAME, label) == text_bytes(obj), 'controller bytes')
    before = bytearray(section(work/prior.NAME, '.ap_start'))
    for cpu in (1, 2):
        for table, routine in (('startups', 'f9'), ('callbacks', 'f10')):
            struct.pack_into('<Q', before, labels[table]-0x180000+8*(cpu-1), labels[f'ap{cpu}_'+routine])
    offset = labels['observer']-0x180000
    require(before[offset] == 0xe8 and struct.unpack_from('<i', before, offset+1)[0]
            == labels['synchronize']-labels['observer']-5, 'original observer call')
    struct.pack_into('<i', before, offset+1, labels['idle_actor']-labels['observer']-5)
    require(before == section(exe, '.ap_start') == section(work/NAME, '.ap_start'), 'AP binding')
    code = section(exe, '.idle_asm')
    require(code == section(work/NAME, '.idle_asm') and code[0xeb:0xee] == b'\xfb\xf4\xfa',
            'uninterrupted STI, HLT, CLI')
    require(section(exe, '.fair_fixture') == section(work/NAME, '.fair_fixture'), 'reporter load')
    meta['binding'].update(ap1_f10=CALLBACK[1], ap2_f10=CALLBACK[2], idle_f2=CALLBACK[3],
                           idle_actor=0x17f000, idle_delivered=0x17f0ed, resumed_a=0x17f17c, resumed_b=0x17f1c7,
                           idle_ready=0x5a0000, second_ready=0x5b0000, second_base=0x5b4000,
                           irq_enter=0x14d608,
                           idle_base=0x5a4000, idle_top=0x5a8000)
    require(all(labels[k] == v for k, v in meta['binding'].items()), 'worker layout')
    meta['ap_controllers'] = controllers
    require(digest((work/NAME).read_bytes()) == IMAGE, 'idle worker image')
    return layout, symbols, sites, meta


IDLE_EVENT = parent_pair.IDLE_EVENT


def split_idle(log):
    events = list(re.finditer(rb'^ *(\d+): v=(\w\w) ', log, re.M))
    rows = list(re.finditer(IDLE_EVENT, log, re.M))
    require(len(events) == log.count(b'v=') == 115+prior.TRACE.events+len(rows) and
            all(int(e[1]) == i for i, e in enumerate(events)), 'global event stream')
    require(1 <= len(rows) <= 2 and len({row[2] for row in rows}) == len(rows),
            'distinct post-HLT deliveries')
    frames, deadlines = {}, {}
    for row in rows:
        seq = int(row[1])
        cpu = int(row[2])-32
        arrivals = [int(e[1]) for e in events[115:] if int(e[2], 16) == 48+cpu]
        require(len(arrivals) == len(prior.timed.PATHS[cpu][0]) and arrivals[6] < seq and
                [int(e[1]) for e in events[115:] if e[2] == row[2]] == [seq], 'timer and IPI order')
        require(row[0].startswith(f'Servicing hardware INT=0x{32+cpu}\n'.encode()), 'vector marker')
        frames[cpu] = parent_pair.interrupt_frame(row[0])
        deadlines[cpu] = [arrivals[6], seq]

    if len(rows) == 1:
        # The other source was drained off stack with IF clear. It has
        # neither a second interrupt ordinal nor a hardware frame.
        frames[3-next(iter(frames))] = None

    def rebase(match):
        i = int(match[1])
        return str(i-sum(int(row[1]) < i for row in rows)).encode().rjust(6)+b': v='

    rest = re.sub(IDLE_EVENT, b'', log, flags=re.M)
    filtered = re.sub(rb'^ *(\d+): v=', rebase, rest, flags=re.M)
    return filtered, frames, deadlines


class DrainTrace(APTrace):
    pending = None

    def validate(self, raw, log, layout, symbols, sites, negative):
        require(self.pending is None, 'missing worker validation')
        normal, frames, deadlines = split_idle(log)
        tasks, stats, altered, words, traces = super().validate(raw, normal, layout, symbols, sites, negative)
        if negative:
            variants = [(b'IP=0018:000000000017f0ed', b'IP=0018:000000000017f0ec'),
                        (b'GS =0000 00000000005b0c00', b'GS =0000 00000000005a0c00'),
                        (b'SP=0010:0000000000485ff0', b'SP=0010:0000000000485fe8')]
            for cpu, (_, ordinal) in deadlines.items():
                point = f'{ordinal}: v={32+cpu}'.encode()
                variants.append((point, f'{ordinal-1}: v={32+cpu}'.encode()))
                variants.append((point, f'{ordinal}: v={35-cpu}'.encode()))
            for needle, bad in variants:
                changed = log.replace(needle, bad, 1)
                require(changed != log, 'missing AP3 mutation')
                try:
                    split_idle(changed)
                except ValueError:
                    traces += 1
                else:
                    raise ValueError('altered AP3 delivery accepted')
        stats.update(wake_deadlines=deadlines, service_order=list(frames),
                     direct_drain=[cpu for cpu in frames if frames[cpu] is None])
        self.pending = frames
        return tasks, stats, altered, words, traces


TRACE = DrainTrace(prior.timed.PATHS, CALLBACK)


def worker_record(cpu, frame):
    worker = parent_pair.worker_record(cpu, frame or [0]*20)
    struct.pack_into('<Q', worker, 0xc00, CALLBACK[3])
    struct.pack_into('<Q', worker, 0xd30, 0x17f17c if cpu == 1 else 0x17f1c7)
    if frame is None:
        struct.pack_into('<Q', worker, 0xc28, 0)
    return worker


def check(raw, negative):
    require(TRACE.pending is not None, 'worker frame missing')
    frames, TRACE.pending = TRACE.pending, None
    timed = prior.timed
    original = prior.kernel.check(raw[:timed.START], negative)
    log = bytearray(b''.join(timed.PATHS[cpu][1] for cpu in (1, 2)))
    for cpu in (1, 2):
        marked = 0x2000101 | ((cpu+1) << 16)
        struct.pack_into('<7Q', log, (cpu-1)*2048+1672, marked, *([0x2000101]*5), 0x2000100)
    kernel, counts = prior.reference()
    worker = worker_record(1, frames[1])+worker_record(2, frames[2])
    struct.pack_into('<2Q', worker, 0xd48, *(0x590000+cpu*0x10000 for cpu in frames))
    first, second = frames
    direct = int(frames[second] is None)
    retried = 0
    for cpu in frames:
        offset = (cpu-1)*single.EXTRA
        mode, = struct.unpack_from('<Q', raw, START+offset+0xd60)
        permitted = (1,) if cpu == first else (2,) if direct else (1, 3)
        require(mode in permitted, 'source and notification mode')
        predecessor = 0x590000+first*0x10000 if frames[cpu] is None else 0
        # A sender may issue the second IPI only after the first priority
        # snapshot. IRR must therefore be clear at both checks.
        struct.pack_into('<3Q', worker, offset+0xd58, 0x30 << 32, mode, predecessor)
        retried += int(mode == 3)
    records = [(raw[timed.START:prior.START], bytes(log), 'timed service'),
               (raw[prior.START:START], kernel, 'kernel transfers'),
               (raw[START:], bytes(worker), 'idle worker')]
    altered = []
    for actual, expected, label in records:
        require(actual == expected, label+' mismatch')
        altered.append(prior.release.scrub_controls(actual, expected) if negative else 0)
    return dict(ap_timed_mutations_refused=altered[0], migration_mutations_refused=altered[1],
                idle_mutations_refused=altered[2], ap_service_grants=TRACE.interrupts,
                ap_wait_overrides=sum(t[2] for t in timed.PATHS.values()),
                ap_continuations=TRACE.interrupts-128, ap_nice_zero=196, ap_nice_ten=69,
                ap_ready_sleeps=2, ap_timer_wakes=2, ap_wrong_wake_refusals=12,
                ap_blocked_claim_refusals=12, ap_invalid_prepares=4, ap_duplicate_wake_refusals=2,
                idle_ipis=2-direct, idle_halts=2-direct, idle_switches=8, idle_resumes=2, idle_retirements=2,
                idle_invalid_routes=4, idle_wrong_or_duplicate_wakes=4, idle_stale_saves=2,
                idle_wrong_or_stale_selects=4, idle_refused_claims=6, idle_terminal_refusals=4,
                early_gate_removal_refused=1, direct_drains=direct, raced_reopens=retried,
                ap1_first=int(first == 1),
                **counts, **original)


if __name__ == '__main__':
    prior.campaign.main(sys.modules[__name__])
