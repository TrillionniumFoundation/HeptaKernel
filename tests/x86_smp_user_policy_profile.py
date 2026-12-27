# SPDX-License-Identifier: GPL-2.0-only
"""Relink only the two HIA AP bodies in a verified peer guest."""
import re
import struct

import test_x86_smp_user_handoff as handoff
from test_x86_smp_stack_pool import digest, require, run, text_bytes


def stack_bound(path, functions):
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
    require(len(frames) == functions and body.count('cr3') == 4 and 'iret' not in body,
            'AP function inventory')

    def depth(fn, path=()):
        require(fn in frames and fn not in path, 'unbounded AP calls')
        return frames[fn]+max([8]+[depth(child, path+(fn,)) for child in children[fn]])

    entry, irq = depth(roots['f9']), depth(roots['f10'])
    bound = irq+160
    require(max(entry, bound) < 65536, 'AP stack bound')
    return dict(setup=entry, callback=irq, irq_bound=bound, irq_slack=65536-bound)


def build(work, compiler, sources, profile):
    layout, symbols, sites, meta = profile.prior.build(work, compiler, sources[:-1])
    controllers, mapped = [], {}
    for cpu in (1, 2):
        source = profile.compose(cpu, sources)
        raw = run(compiler, input=source, env={'PATH': ''})
        require(digest(source) == profile.PROGRAM[cpu] and digest(raw) == profile.OBJECT[cpu] and
                raw == run(compiler, input=source, env={'PATH': ''}), 'next callback')
        obj = work/f'controller_next{cpu}.o'
        obj.write_bytes(raw)
        controllers.append(dict(cpu=cpu, program=digest(source), object_sha256=digest(raw),
                                **stack_bound(obj, profile.FRAMES)))
        mapped[cpu] = text_bytes(obj)
        run('objcopy', f'--prefix-symbols=ap{cpu}_', '--rename-section', f'.text=.ap{cpu}body',
            obj, work/f'body_next{cpu}.o')
    exe = work/'next_user.elf'
    run('ld', '-z', 'noexecstack', '-T', 'peer_user.ld', 'migrate.o',
        'peer0.o', 'peer1.o', 'peer2.o', 'peer3.o', 'final.o', 'choice.o',
        'pool.o', 'dispatch.o', 'failure.o', 'completion.o', 'timer.o', 'roster.o', 'sync.o',
        'vector.o', 'switch.o', 'body_next1.o', 'body_next2.o', 'ap_irq.o', 'ap_entry.o', 'ap_link.o',
        'roots.o', 'leave_code.o', 'wipe_code.o', 'join_code.o', 'linked_cpu.o',
        'linked_charge.o', 'linked_wait.o', 'handover.o', '-o', exe, cwd=work)
    require(not run('nm', '-u', exe), 'next image unresolved symbol')
    run('objcopy', '-O', 'elf32-i386', exe, work/profile.NAME)
    section = handoff.section
    labels = {line[2]: int(line[0], 16) for line in
              map(str.split, run('nm', exe).decode().splitlines()) if len(line) == 3}
    for label in ('.text', '.rodata', '.ap_irq', '.ap_entry', '.user', '.ap_link',
                  '.roots', '.leave', '.wipe', '.return_task', '.join',
                  '.fair_cpu', '.fair_charge', '.fair_wait', '.fair_fixture', '.fair_handoff'):
        require(section(exe, label) == section(work/profile.prior.NAME, label) == section(work/profile.NAME, label),
                'unchanged section '+label)
    before = bytearray(section(work/profile.prior.NAME, '.ap_start'))
    for cpu in (1, 2):
        name = f'.ap{cpu}body'
        require(section(exe, name) == section(work/profile.NAME, name) == mapped[cpu], 'AP callback bytes')
        for table, function in (('startups', 'f9'), ('callbacks', 'f10')):
            struct.pack_into('<Q', before, labels[table]-0x180000+8*(cpu-1),
                             labels[f'ap{cpu}_'+function])
    require(before == section(exe, '.ap_start') == section(work/profile.NAME, '.ap_start'), 'AP binding')
    meta['binding'].update(ap1_f10=profile.CALLBACK[1], ap2_f10=profile.CALLBACK[2])
    require(all(labels[k] == v for k, v in meta['binding'].items()), 'callback locations')
    meta['ap_controllers'] = controllers
    require(digest((work/profile.NAME).read_bytes()) == profile.IMAGE, 'task policy image')
    return layout, symbols, sites, meta
