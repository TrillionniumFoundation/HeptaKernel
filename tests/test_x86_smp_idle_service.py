#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Activate idle AP3 workers on user service milestones, independently of the local sleep timer."""
from pathlib import Path
import re
import struct
import sys
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent/'tools')]
import compose_x86_smp_idle_service as service
import test_x86_smp_idle_drain as drain
import test_x86_smp_idle_pair as pair
import test_x86_smp_user_migrate as prior
from test_x86_smp_stack_pool import digest, require, run, text_bytes
from test_x86_smp_user_handoff import section
from x86_smp_user_policy_profile import stack_bound

NAME = 'idle_service'
SCOPE = 'Wake a halted AP3 after each producer charges its nice-10 user task twelve times'
START, EXTRA = drain.START, drain.EXTRA
BASELINE = drain.IMAGE
IMAGE = 'e1cb135ae8ebed882edf01e4cc3d1d1ee07033f01ff79b67e29ac54903aed6bf'
CALLBACK = {1: 0x159ab8, 2: 0x169ac9, 3: drain.CALLBACK[3]}
PROGRAM = {
    1: 'ef31354a874f19e61851b1086592698d9013d8f5d8f60a20a1250b649bbf106e',
    2: '6ae027eade80a9c22ef258963dc37a01ac10b2bd926ffdef80b8105ec1486c1a',
}
OBJECT = {
    1: 'd9c6dc92e2ed103f26983eea9ac5e76e0cfd27ad070bc8cdcb2d02cf1add533e',
    2: 'e7c5974ce6b1e809721c2bf268ffd35b0eeca44c17e9210bc367c5b426773c40',
}


def inputs(root, switch, clock, gate, entry):
    return drain.inputs(root, switch, clock, gate, entry)+[
        service.SOURCE, HERE/'fixtures/x86_smp_idle_service.c']


def host_trial(work, compiler, body, probe):
    source = (b'hia-asm.v1 hepta.hia.program.kernel-tlb.v1 selfhost_elf\nexports(f25)\n'
              + body[:body.index(b'fn f26(')])
    raw = run(compiler, input=source, env={'PATH': ''})
    require(digest(raw) == '44d378ec420ab6184e650d82d402fb4583395b84d4453d30553ede08da78498f',
            'service observer object')
    (work/'charge_trigger.o').write_bytes(raw)
    (work/'charge_trigger.c').write_bytes(probe)
    run('cc', '-std=c11', '-Wall', '-Wextra', '-Werror', '-O2', '-fno-pie', '-no-pie',
        '-Wl,-z,noexecstack', '-Wl,--section-start=.workers=0x5a0000', '-Wl,--section-start=.history=0x55a000',
        'charge_trigger.c', 'charge_trigger.o', '-o', 'service_model', cwd=work)
    require(run(work/'service_model') == b'20480 events, 128 releases, 14769 refusals\n',
            'service release decisions')


def build(work, compiler, sources):
    trigger, probe = sources[-2:]
    host_trial(work, compiler, trigger, probe)
    layout, symbols, sites, meta = drain.build(work, compiler, sources[:-2])
    previous = work/drain.NAME
    require(digest(previous.read_bytes()) == BASELINE, 'drain predecessor')
    parent = sources[:-14]
    ready, user, timer, timed = parent[-6:-2]
    _, _, ipi, wait, _, dispatch, _, _, fixture = sources[-14:-5]
    pending = sources[-5]
    objects, controllers = [], []
    for cpu in (1, 2):
        code = service.compose(cpu, ready, user, timer, timed, wait, ipi, dispatch,
                               CALLBACK[cpu], pending, trigger)
        obj = work/f'service_timer_{cpu}.o'
        raw = run(compiler, input=code, env={'PATH': ''})
        require(digest(code) == PROGRAM[cpu] and digest(raw) == OBJECT[cpu]
                and raw == run(compiler, input=code, env={'PATH': ''}), 'service timer object')
        obj.write_bytes(raw)
        objects.append(obj)
        controllers.append(dict(cpu=cpu, program=PROGRAM[cpu], object_sha256=OBJECT[cpu],
                                **stack_bound(obj, 27)))
    worker = work/'controller_idle3.o'
    require(digest(worker.read_bytes()) == drain.OBJECT[3], 'idle receiver object')
    controllers.append(meta['ap_controllers'][2])
    with patch.object(pair, 'NAME', NAME):
        exe, labels = pair.link(work, service.drain.harness(fixture), [*objects, worker])
    for label in ('.text', '.rodata', '.ap_irq', '.ap_entry', '.user', '.ap_link', '.roots',
                  '.leave', '.wipe', '.return_task', '.join', '.fair_cpu', '.fair_charge',
                  '.fair_wait', '.fair_handoff', '.fair_fixture', '.idle_body', '.idle_asm'):
        require(section(exe, label) == section(previous, label) == section(work/NAME, label),
                'preserved '+label)
    start = bytearray(section(previous, '.ap_start'))
    for cpu, obj in enumerate(objects, 1):
        label = f'.ap{cpu}body'
        require(section(exe, label) == text_bytes(obj) == section(work/NAME, label), label)
        for table, fn in (('startups', 'f9'), ('callbacks', 'f10')):
            struct.pack_into('<Q', start, labels[table]-0x180000+8*(cpu-1), labels[f'ap{cpu}_'+fn])
    require(start == section(exe, '.ap_start') == section(work/NAME, '.ap_start'), 'timer bindings')
    meta['binding'].update(ap1_f10=CALLBACK[1], ap2_f10=CALLBACK[2])
    require(all(labels[k] == v for k, v in meta['binding'].items()), 'guest layout')
    meta['ap_controllers'] = controllers
    meta['activation_host'] = dict(events=20480, publications=128, refusals=14769)
    require(digest((work/NAME).read_bytes()) == IMAGE, 'service image')
    return layout, symbols, sites, meta


def trigger(cpu):
    slots, records, _ = prior.timed.PATHS[cpu]
    low = 2-cpu
    index = [n for n, slot in enumerate(slots, 1) if slot == low][11]
    before, after = records[(index-1)*8:index*8], records[index*8:(index+1)*8]
    require(before[low] == 11 and after[low] == 12 and before[1-low] == after[1-low]
            and sum(after[:2]) == index, 'service crossing')
    return index, after


TRIGGERS = {cpu: trigger(cpu) for cpu in (1, 2)}


def delivery(cpu, arrivals, ordinal):
    event = TRIGGERS[cpu][0]
    require(len(arrivals) == len(prior.timed.PATHS[cpu][0]) and arrivals[event-1] < ordinal,
            'worker delivery before user service threshold')
    return [arrivals[event-1], ordinal]


class ServiceTrace(drain.DrainTrace):
    def validate(self, raw, log, layout, symbols, sites, negative):
        result = super().validate(raw, log, layout, symbols, sites, negative)
        tasks, stats, altered, words, traces = result
        arrivals = list(re.finditer(rb'^ *(\d+): v=(\w\w) ', log, re.M))[115:]
        deliveries = {}
        for cpu, (_, ordinal) in stats['wake_deadlines'].items():
            events = [int(e[1]) for e in arrivals if int(e[2], 16) == 48+cpu]
            deliveries[cpu] = delivery(cpu, events, ordinal)
            if negative:
                try:
                    delivery(cpu, events, deliveries[cpu][0])
                except ValueError:
                    traces += 1
                else:
                    raise ValueError('premature IPI accepted')
        stats.update(service_crossings={cpu: item[0] for cpu, item in TRIGGERS.items()},
                     worker_deliveries=deliveries)
        return tasks, stats, altered, words, traces


TRACE = ServiceTrace(prior.timed.PATHS, CALLBACK)
previous_worker = drain.worker_record


def worker_record(cpu, frame):
    expected = previous_worker(cpu, frame)
    expected[0xd78:0xd80] = TRIGGERS[cpu][1]
    return expected


def check(raw, negative):
    # The AP3 frame, pending-word state and full worker checks are unchanged.
    with patch.object(drain, 'TRACE', TRACE), patch.object(drain, 'worker_record', worker_record):
        result = drain.check(raw, negative)
    result.update(service_publications=2, local_deadline_publications=0)
    return result


if __name__ == '__main__':
    prior.campaign.main(sys.modules[__name__])
