#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exchange previously running B jobs between the two APs, then send them home."""
from pathlib import Path
import re
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent/'tools'))
import compose_x86_smp_user_peer as peer
import test_x86_smp_user_migrate as prior
from x86_smp_peer_trace import PeerTrace
from test_x86_smp_stack_pool import digest, require, run, text_bytes

NAME = 'peer_user'
SCOPE = 'Two timed CPL3 jobs move between APs and return home, followed by kernel handoffs'
START, EXTRA = prior.START, prior.EXTRA
BASELINE = prior.IMAGE
IMAGE = 'cc9367d83c9438a1cdd3aa5fe4d63ae441598cbf12eb9b293cf5dc68320fbad3'
PROGRAM = {
    1: 'a6fa1387a93ada551c9d2582fd14495cbf9c006eb43ef9d4357a8887802fcae9',
    2: '566cd24bebec592c1a0fbec5107e669a0abe5422ddf8b465f3ad7d63b3af1073',
}
OBJECT = {
    1: 'fc9df2881f10f4b448b3537724d3fcb0cf6495a1883bdf872a7615e13ee21122',
    2: '3f4db6ad08120c360977b42228664fd79bbb95296056d0dd41f46b29d850ce67',
}
CALLBACK = {1: 0x156ab9, 2: 0x166ab9}
handoff = prior.kernel.handoff
TRACE = PeerTrace(prior.timed.PATHS, CALLBACK)


def inputs(root, switch, clock, gate, entry):
    return prior.inputs(root, switch, clock, gate, entry)+[peer.SOURCE]


def peer_stack(path):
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
    require(len(frames) == 20 and body.count('cr3') == 4 and 'iret' not in body,
            'AP function inventory')

    def depth(fn, path=()):
        require(fn in frames and fn not in path, 'unbounded AP calls')
        return frames[fn]+max([8]+[depth(child, path+(fn,)) for child in children[fn]])

    entry, irq = depth(roots['f9']), depth(roots['f10'])
    bound = irq+160
    require(max(entry, bound) < 65536, 'AP stack bound')
    return dict(setup=entry, callback=irq, irq_bound=bound, irq_slack=65536-bound)


def build(work, compiler, sources):
    layout, symbols, sites, meta = prior.build(work, compiler, sources[:-1])
    controllers, mapped = [], {}
    for cpu in (1, 2):
        source = peer.compose(cpu, *sources[-7:-3], sources[-1], CALLBACK[cpu])
        raw = run(compiler, input=source, env={'PATH': ''})
        require(digest(source) == PROGRAM[cpu] and digest(raw) == OBJECT[cpu] and
                raw == run(compiler, input=source, env={'PATH': ''}), 'peer callback')
        obj = work/f'controller_peer{cpu}.o'
        obj.write_bytes(raw)
        controllers.append(dict(cpu=cpu, program=digest(source), object_sha256=digest(raw),
                                **peer_stack(obj)))
        mapped[cpu] = text_bytes(obj)
        run('objcopy', f'--prefix-symbols=ap{cpu}_', '--rename-section', f'.text=.ap{cpu}body',
            obj, work/f'body_peer{cpu}.o')
    linker = (work/'migrate.ld').read_bytes()
    # The larger callbacks have a new position within the same kernel text mapping.
    for name in (b'    .ap1body 0x182000 : { *(.ap1body) } :text\n',
                 b'    .ap2body 0x188000 : { *(.ap2body) } :text\n'):
        linker = handoff.once(linker, name, b'')
    marker = b'    .ap_start 0x180000'
    linker = handoff.once(linker, marker, b'    .ap1body 0x150000 : { *(.ap1body) } :text\n'
                          b'    .ap2body 0x160000 : { *(.ap2body) } :text\n'+marker)
    (work/'peer_user.ld').write_bytes(linker)
    exe = work/'peer_user.elf'
    run('ld', '-z', 'noexecstack', '-T', 'peer_user.ld', 'migrate.o',
        'peer0.o', 'peer1.o', 'peer2.o', 'peer3.o', 'final.o', 'choice.o',
        'pool.o', 'dispatch.o', 'failure.o', 'completion.o', 'timer.o', 'roster.o', 'sync.o',
        'vector.o', 'switch.o', 'body_peer1.o', 'body_peer2.o', 'ap_irq.o', 'ap_entry.o', 'ap_link.o',
        'roots.o', 'leave_code.o', 'wipe_code.o', 'join_code.o', 'linked_cpu.o',
        'linked_charge.o', 'linked_wait.o', 'handover.o', '-o', exe, cwd=work)
    require(not run('nm', '-u', exe), 'peer image unresolved symbol')
    run('objcopy', '-O', 'elf32-i386', exe, work/NAME)
    section = handoff.section
    labels = {line[2]: int(line[0], 16) for line in
              map(str.split, run('nm', exe).decode().splitlines()) if len(line) == 3}
    for label in ('.text', '.rodata', '.ap_irq', '.ap_entry', '.user', '.ap_link',
                  '.roots', '.leave', '.wipe', '.return_task', '.join',
                  '.fair_cpu', '.fair_charge', '.fair_wait', '.fair_fixture', '.fair_handoff'):
        require(section(exe, label) == section(work/prior.NAME, label) == section(work/NAME, label),
                'unchanged section '+label)
    before = bytearray(section(work/prior.NAME, '.ap_start'))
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
    require(digest((work/NAME).read_bytes()) == IMAGE, 'peer image')
    return layout, symbols, sites, meta


def check(raw, negative):
    timed = prior.timed
    first = prior.kernel.check(raw[:timed.START], negative)
    actual = raw[timed.START:START]
    expected = bytearray(b''.join(timed.PATHS[cpu][1] for cpu in (1, 2)))
    for index in (0, 1):
        offset = index*2048+1536
        struct.pack_into('<2Q', expected, offset, 0x5000200, 0xd000200)
    require(actual == expected, 'peer arrival stamps and timed service')
    expected_kernel, counts = prior.reference()
    require(raw[START:] == expected_kernel, 'migrated kernel task evidence')
    altered = changed = 0
    if negative:
        altered = prior.release.scrub_controls(actual, bytes(expected))
        changed = prior.release.scrub_controls(raw[START:], expected_kernel)
    return dict(ap_timed_mutations_refused=altered, ap_service_grants=TRACE.interrupts,
                ap_wait_overrides=sum(t[2] for t in timed.PATHS.values()),
                ap_continuations=TRACE.interrupts-128, ap_nice_zero=196,
                ap_nice_ten=69, ap_sleep_arms=2, ap_timer_wakes=2, ap_after_wake_service=2,
                ap_peer_moves=4, ap_peer_refused=8, ap_peer_remote_samples=sum(TRACE.service.values()),
                migration_mutations_refused=changed, **counts, **first)


if __name__ == '__main__':
    prior.campaign.main(sys.modules[__name__])
