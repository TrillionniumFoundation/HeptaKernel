#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Resume two suspended kernel tasks on each partner CPU after timed CPL3 work."""
import ctypes as C
import os
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent/'tools'))
import compose_task_fair_handoff as numeric
import test_task_fair_eligible as eligible
import test_x86_smp_user_timed as timed
import test_x86_smp_user_fair as kernel
import test_x86_smp_user_release as release
import x86_smp_weighted_campaign as campaign
from test_task_fair_groups import read, write
from test_task_fair_vruntime import LIMIT, address, buffer
from test_x86_smp_stack_pool import digest, require, run, text_bytes

NAME = 'migrate'
SCOPE = 'Suspended pairs moved to partner CPUs after real AP CPL3 deadline wakes'
SOURCE = HERE/'fixtures/x86_smp_user_migrate.S'
START = timed.START+timed.EXTRA
EXTRA = kernel.EXTRA
TRACE = timed.TRACE
BASELINE = timed.IMAGE
PROGRAM = 'ca376b9806d4cdf6cae1d6b287853c195ef67b75b8348289eeee5a324c875cb9'
OBJECT = '1c3998a619bdd9d5d83f51c3007575dffc4aa8bc88eb6bd506192f7ab401d026'
IMAGE = '79b4df1231e5d1b6e5d9c38727ae66048b80710257d1066f0e27755ad6dd90e2'
WIDTH = 376
ORIGINAL = kernel.model()[0]


def inputs(root, switch, clock, gate, entry):
    return timed.inputs(root, switch, clock, gate, entry)+[SOURCE, numeric.SOURCE]


def assembly(original, fixture):
    once = kernel.handoff.once
    observer = once(original, b'    jb fair_round\n    mov $2,%eax\n',
                    b'    jb fair_round\n    cmpq $3,16(%r12)\n    je migration_done\n'
                    b'    mov $2,%eax\n')
    observer = once(observer, b'    jnz user_park\n    all_phases 2\n',
                    b'    jnz migration_wait\n    all_phases 2\n')
    observer = once(observer, b'    emit ap_weight_log,4096\n    mov $16,%eax\n',
                    b'    emit ap_weight_log,4096\n    jmp migration_start\n')
    observer = once(observer, b'fair_begin: .skip 8\n',
                    b'fair_begin: .skip 8\nfair_handoff_ready: .skip 8\n')
    return observer+b'\n'+fixture


def plan(record, target, permit):
    if len(record) != WIDTH or target >= 4:
        return None
    source = target ^ 1
    pair = (1 << target) | (1 << source)
    if permit != pair:
        return None
    expected = ORIGINAL[8192*source:8192*source+WIDTH]
    for offset in (0, 8, 16, 32, 40, 48, 264, 312, 320, 336, 344):
        if read(record, offset) != read(expected, offset):
            return None
    return kernel.cpu.layout([1024]*4, [(1, pair, target+1)]*2, target)


def host_cases(fn):
    data, _ = kernel.model()
    count = 0
    for source in range(4):
        target = source ^ 1
        permit = 3 << (target & 2)
        row = data[source*8192:source*8192+WIDTH]
        trials = [(row, target, permit, size) for size in (0, 95, 96, 97)]
        trials.extend((row, i, permit, 96) for i in (source, target ^ 2, 4, LIMIT))
        trials.extend((row, target, m, 96) for m in (0, 1 << source, 15, LIMIT))
        trials.extend((bad, target, permit, 96) for bad in (b'', row[:-1], row+b'\0'))
        for offset in (0, 8, 16, 32, 40, 48, 264, 312, 320, 336, 344):
            trials.append((write(row, offset, read(row, offset)^1), target, permit, 96))
        for payload, cpu, mask, size in trials:
            expected = plan(payload, cpu, mask) if size == 96 else None
            origin, out = buffer(payload), buffer(b'\xa5'*size)
            before = bytes(out)
            observed = fn(address(origin), len(payload), cpu, mask, address(out), size)
            require(observed == int(expected is not None), 'handoff status')
            require(origin == buffer(payload) and
                    out == (before if expected is None else buffer(expected)), 'handoff bytes')
            count += 1
    return count


def build(work, compiler, sources):
    layout, symbols, sites, meta = timed.build(work, compiler, sources[:-2])
    disjoint = Path(os.environ['HIA_DISJOINT']).resolve(strict=True)
    operation = 'native_fair_handoff_v1'
    source = numeric.compose(kernel.fair.SOURCE.read_bytes(), sources[-1])
    fn = eligible.compile_hia(disjoint, work, source, PROGRAM, OBJECT, operation)
    p, u = C.c_void_p, C.c_uint64
    fn.argtypes = [p, u, u, u, p, u]
    fn.restype = u
    meta['handoff_unit_cases'] = host_cases(fn)
    obj = work/(operation+'.o')
    require(digest(obj.read_bytes()) == OBJECT, 'handoff object')
    depth = kernel.stack_bound(obj, [operation])[operation]
    require(depth <= 65536-meta['fair_controller_slack'], 'increased stack usage')
    meta['migration_stack'] = depth
    run('objcopy', '--rename-section', '.text=.fair_handoff', obj, work/'handover.o')
    observer = assembly((work/'weighted_user.S').read_bytes(), sources[-2])
    marker = b'    ASSERT(. <= 0x200000, "weighted fixture exceeds text")'
    linker = kernel.handoff.once((work/'weighted_user.ld').read_bytes(), marker,
                                 b'    .fair_handoff 0x1f0000 : { *(.fair_handoff) } :text\n'+marker)
    (work/'migrate.S').write_bytes(observer)
    (work/'migrate.ld').write_bytes(linker)
    exe = work/'migrate.elf'
    run('as', '--64', '--defsym', 'variant=0', 'migrate.S', '-o', 'migrate.o', cwd=work)
    run('ld', '-z', 'noexecstack', '-T', 'migrate.ld', 'migrate.o',
        'peer0.o', 'peer1.o', 'peer2.o', 'peer3.o', 'final.o', 'choice.o',
        'pool.o', 'dispatch.o', 'failure.o', 'completion.o', 'timer.o', 'roster.o', 'sync.o',
        'vector.o', 'switch.o', 'body_w1.o', 'body_w2.o', 'ap_irq.o', 'ap_entry.o', 'ap_link.o',
        'roots.o', 'leave_code.o', 'wipe_code.o', 'join_code.o', 'linked_cpu.o',
        'linked_charge.o', 'linked_wait.o', 'handover.o', '-o', exe, cwd=work)
    require(not run('nm', '-u', exe), 'unresolved migration symbol')
    run('objcopy', '-O', 'elf32-i386', exe, work/NAME)
    section = kernel.handoff.section
    for label in ('.text', '.rodata', '.ap_start', '.ap1body', '.ap2body', '.ap_irq',
                  '.ap_entry', '.user', '.ap_link', '.roots', '.leave', '.wipe', '.return_task',
                  '.join', '.fair_cpu', '.fair_charge', '.fair_wait'):
        require(section(exe, label) == section(work/timed.NAME, label) == section(work/NAME, label),
                'unchanged section '+label)
    require(section(exe, '.fair_fixture') == section(work/NAME, '.fair_fixture'), 'handoff observer')
    require(section(exe, '.fair_handoff') == section(work/NAME, '.fair_handoff') == text_bytes(obj),
            'numeric handoff')
    labels = {line[2]: int(line[0], 16) for line in
              map(str.split, run('nm', exe).decode().splitlines()) if len(line) == 3}
    require(all(labels[k] == v for k, v in meta['binding'].items()) and
            labels['fair_records'] == kernel.BANK and labels['fair_stacks'] == kernel.STACKS,
            'migration bindings')
    require(digest((work/NAME).read_bytes()) == IMAGE, 'migration image')
    return layout, symbols, sites, meta


def reference():
    expected = bytearray(ORIGINAL)
    switches = overrides = charges = 0
    for source in range(4):
        target = source ^ 1
        base = source*8192
        mask = (1 << source) | (1 << target)
        owner = plan(ORIGINAL[base:base+WIDTH], target, mask)
        table = ORIGINAL[base+64:base+256]
        waiting = ORIGINAL[base+352:base+376]
        old_controller, a, b = struct.unpack_from('<3Q', ORIGINAL, base+32)
        controller = 0x456000+target*65536
        struct.pack_into('<Q', expected, base+16, 4)
        struct.pack_into('<Q', expected, base+32, controller-56)
        struct.pack_into('<6Q', expected, base+432, target, controller, old_controller, 31, a, b)
        expected[base+256:base+352] = owner
        expected[base+512:base+608] = owner
        expected[base+640:base+736] = bytes([0xa5])*96
        consumed = [0, 0]
        for turn in range(kernel.ROUNDS):
            offset = base+1024+turn*192
            decision = kernel.cpu.model(table, owner, 'cpu')
            assigned, _, _, parent, _, baseline = kernel.cpu.OUTPUT.unpack(decision)
            require(assigned == 3 and parent == 1, 'migration selection')
            slot = kernel.events.wait_pick(waiting, assigned, baseline)
            require(slot in (1, 2), 'migrated task')
            index = slot-1
            consumed[index] += 1
            waiting = kernel.events.wait_step(waiting, assigned, 1 << index)
            require(waiting is not None, 'migrated age')
            parents, tasks, cursor = kernel.groups.unpack(table)
            charge = kernel.fair.charged(tasks[index][:40], 1)
            group = kernel.fair.charged(parents[0][:40], 1)
            tasks[index] = charge+tasks[index][40:]
            parents[0] = write(group+parents[0][40:], 48, slot % 2)
            table = kernel.groups.state(parents, tasks, cursor)
            live_rsp = kernel.STACKS+source*32768+slot*16384-16
            frame = struct.pack('<5Q', slot, live_rsp, target, slot, read(charge, 16))
            expected[offset:offset+192] = decision+frame+waiting+charge+group
            switches += 2
            charges += 2
            overrides += int(slot != baseline)
        require(all(consumed) and sum(consumed) == kernel.ROUNDS, 'unserved migrant')
        expected[base+64:base+256] = table
        expected[base+352:base+376] = waiting
    return bytes(expected), dict(migrated_pairs=4, migrated_tasks=8, migration_switches=switches,
                                 migration_wait_overrides=overrides, migration_charges=charges,
                                 migration_refusals=20)


def check(raw, negative):
    original = timed.check(raw[:START], negative)
    actual = raw[START:]
    expected, counts = reference()
    require(actual == expected, 'migrated registers, stack or CPU assignment')
    changed = release.scrub_controls(actual, expected) if negative else 0
    return dict(migration_mutations_refused=changed, **counts, **original)


if __name__ == '__main__':
    campaign.main(sys.modules[__name__])

