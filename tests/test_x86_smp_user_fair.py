#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Run native fair decisions on four CPUs after the CPL3 rejoin campaign."""
from pathlib import Path
import os
import re
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import x86_smp_user_release_campaign as campaign
import test_x86_smp_user_rejoin as prior
import test_x86_smp_user_handoff as handoff
import test_task_fair_groups as groups
import test_task_fair_cpu as cpu
import test_task_fair_events as events
import test_task_fair_vruntime as fair
from test_x86_smp_stack_pool import digest, require, run, text_bytes

SOURCE = HERE/'fixtures/x86_smp_user_fair.S'
NAME = 'weighted'
SCOPE = 'Four fixed CPU-local weighted task pairs with bounded waits after kernel rejoin'
BASELINE = prior.IMAGE
PROGRAM = cpu.PROGRAM
OBJECT = cpu.OBJECT
IMAGE = '230a8ce6413e143405da0897b508a49fe37c53e85cc06f9c2fd7c637050dd738'
START = prior.START+prior.EXTRA
EXTRA = 4*8192
BANK = 0x560000
STACKS = 0x570000
ROUNDS = 32


def inputs(root, switch, clock, gate, entry):
    ev = events.build
    return prior.inputs(root, switch, clock, gate, entry)+[
        SOURCE, fair.SOURCE, groups.build.GROUPS, cpu.build.SOURCE,
        ev.relocation.SOURCE, ev.SOURCE, ev.WAIT]


def setup(index):
    levels = [0, 10] if index % 2 == 0 else [10, 0]
    table = groups.state([groups.row()], [groups.row(nice=n) for n in levels])
    layout = cpu.layout([1024]*4, [(1, 1 << index, index+1)]*2, index)
    ages = events.ages(3, [0, 0])
    require((len(table), len(layout), len(ages)) == (192, 96, 24), 'queue shape')
    return table, layout, ages


def stack_bound(path, names):
    body = run('objdump', '-d', '-M', 'intel', '--no-show-raw-insn', path).decode()
    code = [(int(pc, 16), ' '.join(op.split())) for pc, op in
            re.findall(r'^ *([0-9a-f]+):\s+([^\n]+)', body, re.M)]
    roots = {name: int(address, 16) for address, name in
             re.findall(r'^([0-9a-f]+) <(native_fair_\w+)>:', body, re.M)}
    frames, children = {}, {}
    for i, (address, op) in enumerate(code):
        if op == 'push rbp':
            require(code[i+1][1] == 'mov rbp,rsp' and code[i+2][1].startswith('sub rsp,0x'),
                    'native prologue')
            fn = address
            frames[fn] = int(code[i+2][1].split(',')[1], 16)+16
            children[fn] = []
        elif op.startswith('call '):
            children[fn].append(int(op.split()[1], 16))

    def walk(fn, path=()):
        require(fn in frames and fn not in path, 'unbounded HIA call graph')
        return frames[fn]+max([0]+[walk(t, path+(fn,)) for t in children[fn]])

    return {name: walk(roots[name]) for name in names}


def compile_fair(work, sources):
    fixture, accounting, tree, placement, relocation, adapter, waiting = sources
    selector = cpu.build.compose(accounting, tree, placement)
    event = events.build.compose(accounting, tree, relocation, adapter, waiting)
    compiler = Path(os.environ['HIA_DISJOINT']).resolve(strict=True)
    require(digest(compiler.read_bytes()) == fair.COMPILER, 'numeric compiler')
    bounds = {}
    objects = []
    for tag, program, profile, operations in (
            ('cpu', selector, cpu, ('cpu',)),
            ('charge', accounting, fair, ('charge',)),
            ('wait', event, events, ('wait_pick', 'wait_step'))):
        require(digest(program) == profile.PROGRAM, 'numeric source '+tag)
        raw = run(compiler, input=program, env={'PATH': ''})
        require(digest(raw) == profile.OBJECT and raw == run(compiler, input=program, env={'PATH': ''}),
                'numeric object '+tag)
        obj = work/('numeric_'+tag+'.o')
        obj.write_bytes(raw)
        require(not run('nm', '-u', obj), 'numeric dependencies')
        bounds.update(stack_bound(obj, ['native_fair_'+op+'_v1' for op in operations]))
        section = '.fair_'+tag
        dest = work/('linked_'+tag+'.o')
        run('objcopy', '--rename-section', '.text='+section, obj, dest)
        objects.append((dest, section, text_bytes(obj)))
    require(digest(compiler.read_bytes()) == fair.COMPILER, 'numeric compiler changed')
    controller = max(56, *bounds.values())
    job = 16+max(56, bounds['native_fair_charge_v1'])
    require(controller < 65536 and job < 16384, 'weighted stacks')
    meta = dict(fair_stack=bounds, fair_controller_slack=65536-controller,
                fair_task_slack=16384-job, fair_compiler=fair.COMPILER,
                fair_charge_object=fair.OBJECT, fair_wait_object=events.OBJECT)
    return fixture, objects, meta


def assembly(original, fixture):
    # Redirect the already completed APs. Keep the branch widths and the
    # original user-return and peer-release code at their existing addresses.
    result = handoff.once(original, b'    xchg %rax,56(%r13)\n    jmp user_park\npost_peer:',
                          b'    xchg %rax,56(%r13)\n    jmp fair_wait\npost_peer:')
    result = handoff.once(result, b'    jz post_report\n    jmp user_park\n',
                          b'    jz post_report\n    jmp fair_wait\n')
    result = handoff.once(result, b'    emit pool+0x9000,65536\n    mov $16,%eax\n',
                          b'    emit pool+0x9000,65536\n    jmp fair_boot\n')
    return result+b'\n'+fixture


def build(work, compiler, sources):
    layout, symbols, sites, meta = prior.build(work, compiler, sources[:-7])
    fixture, objects, extra = compile_fair(work, sources[-7:])
    (work/'queues.bin').write_bytes(b''.join(b''.join(setup(i)) for i in range(4)))
    start = assembly((work/'rejoin.S').read_bytes(), fixture)
    linker = (work/'rejoin.ld').read_bytes()
    marker = b'    . = 0x400000;'
    linker = handoff.once(linker, marker, b'''    .fair_cpu 0x1b0000 : { *(.fair_cpu) } :text
    .fair_charge 0x1c0000 : { *(.fair_charge) } :text
    .fair_wait 0x1d0000 : { *(.fair_wait) } :text
    .fair_fixture 0x1e0000 : { *(.fair_fixture) } :text
    ASSERT(. <= 0x200000, "weighted fixture exceeds text")
'''+marker)
    marker = b'    ASSERT(. <= 0x600000, "stack overflow")'
    linker = handoff.once(linker, marker,
                          b'    .fair_data 0x560000 (NOLOAD) : { *(.fair_data) } :data\n'+marker)
    (work/'weighted.S').write_bytes(start)
    (work/'weighted.ld').write_bytes(linker)
    exe = work/'weighted.elf'
    run('as', '--64', '--defsym', 'variant=0', 'weighted.S', '-o', 'weighted.o', cwd=work)
    run('ld', '-z', 'noexecstack', '-T', 'weighted.ld', 'weighted.o',
        'peer0.o', 'peer1.o', 'peer2.o', 'peer3.o', 'final.o', 'choice.o',
        'pool.o', 'dispatch.o', 'failure.o', 'completion.o', 'timer.o', 'roster.o', 'sync.o',
        'vector.o', 'switch.o', 'ap1body.o', 'ap2body.o', 'ap_irq.o', 'ap_entry.o', 'ap_link.o',
        'roots.o', 'leave_code.o', 'wipe_code.o', 'join_code.o', *(o[0] for o in objects),
        '-o', exe, cwd=work)
    require(not run('nm', '-u', exe), 'unresolved weighted guest')
    run('objcopy', '-O', 'elf32-i386', exe, work/NAME)
    addresses = {line[2]: int(line[0], 16) for line in
                 map(str.split, run('nm', exe).decode().splitlines()) if len(line) == 3}
    section = handoff.section
    for name in ('.text', '.rodata', '.ap1body', '.ap2body', '.ap_irq', '.ap_entry', '.user',
                 '.ap_link', '.roots', '.leave', '.wipe', '.return_task', '.join'):
        require(section(exe, name) == section(work/'rejoin', name) == section(work/NAME, name),
                'unchanged section '+name)
    for _, name, source in objects:
        require(section(exe, name) == section(work/NAME, name) == source, 'numeric bytes '+name)
    for name in ('.ap_start', '.fair_fixture'):
        require(section(exe, name) == section(work/NAME, name), 'observer load '+name)
    require(all(addresses[k] == v for k, v in meta['binding'].items()), 'binding drift')
    require(addresses['post_task'] == 0x1a1000 and addresses['post_stop'] == 0x1a106a and
            addresses['post'] == 0x559280 and addresses['fair_records'] == BANK and
            addresses['fair_stacks'] == STACKS, 'fixed addresses')
    require(digest((work/NAME).read_bytes()) == IMAGE, 'weighted image')
    return layout, symbols, sites, dict(**extra, **meta)


def model():
    snapshot = bytearray(EXTRA)
    counts = dict(weighted_jobs=8, weighted_decisions=0, weighted_overrides=0,
                  weighted_fast=0, weighted_slow=0, weighted_switches=0,
                  weighted_charges=0, weighted_refusals=24)
    for i in range(4):
        origin = i*8192
        table, layout, waiting = setup(i)
        controller = 0x456000+i*65536
        tops = [STACKS+i*32768+16384*(j+1) for j in range(2)]
        saved = [top-64 for top in tops]
        grants = [0, 0]
        for turn in range(ROUNDS):
            offset = origin+1024+turn*192
            decision = cpu.model(table, layout, 'cpu')
            mask, _, _, parent, _, baseline = cpu.OUTPUT.unpack(decision)
            require(mask == 3 and parent == 1, 'owner mask')
            slot = events.wait_pick(waiting, mask, baseline)
            require(slot in (1, 2), 'weighted selection')
            index = slot-1
            grants[index] += 1
            waiting = events.wait_step(waiting, mask, 1 << index)
            require(waiting is not None, 'waiting bound')
            parents, tasks, cursor = groups.unpack(table)
            charged = fair.charged(tasks[index][:40], 1)
            combined = fair.charged(parents[0][:40], 1)
            tasks[index] = charged+tasks[index][40:]
            parents[0] = groups.write(combined+parents[0][40:], 48, slot % 2)
            table = groups.state(parents, tasks, cursor)
            witness = struct.pack('<5Q', slot, tops[index]-16, i, slot, grants[index])
            snapshot[offset:offset+192] = decision+witness+waiting+charged+combined
            saved[index] = tops[index]-72
            counts['weighted_decisions'] += 1
            counts['weighted_overrides'] += int(slot != baseline)
            counts['weighted_switches'] += 2
            counts['weighted_charges'] += 2
        fast = grants[i % 2]
        slow = grants[1-i % 2]
        require(fast > slow > 1, 'distinct weighted service')
        counts['weighted_fast'] += fast
        counts['weighted_slow'] += slow
        struct.pack_into('<8Q', snapshot, origin, i, controller, 2, 63, controller-56,
                         *saved, BANK+offset)
        snapshot[origin+64:origin+376] = table+layout+waiting
        snapshot[origin+384:origin+432] = bytes([0x5a])*48
    require(counts['weighted_overrides'] > 0, 'no waiting intervention')
    return bytes(snapshot), counts


def check(raw, negative):
    before = prior.check(raw[:START], negative)
    actual = raw[START:]
    expected, counts = model()
    require(actual == expected, 'weighted task trace')
    changes = prior.release.scrub_controls(actual, expected) if negative else 0
    return dict(weighted_mutations_refused=changes, **counts, **before)


if __name__ == '__main__':
    campaign.main(sys.modules[__name__])
