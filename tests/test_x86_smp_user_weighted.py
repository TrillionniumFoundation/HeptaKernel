#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Run weighted HIA task selection in the two AP-local CPL3 timer callbacks."""
from pathlib import Path
import re
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent/'tools'))
import x86_smp_weighted_trace as trace
import x86_smp_weighted_campaign as campaign
import test_x86_smp_user_fair as prior
import test_x86_smp_user_handoff as handoff
import compose_x86_smp_user_weighted as weighted
from test_x86_smp_stack_pool import digest, require, run, text_bytes

NAME = 'weighted_user'
SCOPE = 'Weighted AP-local CPL3 timer choices followed by HIA kernel dispatch on four CPUs'
BASELINE = prior.IMAGE
PROGRAM = {
    1: '66428b341ec57c855f6adaec589bafa9ef153d9389e5d6734e304aff4f2176d9',
    2: 'cdf2a48e5df13db13f7947790f172f10d222a70a53aaf6846efc79efa4f9be1e',
}
OBJECT = {
    1: 'd3aafb61eeecb546a21c3539c94be04a0fe95269c176e72c6494ba4dad2d53b9',
    2: '6976313e73cfeafe231ca901857258eef7a858e108d8820e5595f1eb402189cd',
}
CALLBACK = trace.CALLBACK
TRACE = trace.REFERENCE
POLICY = weighted
IMAGE = '682445b004359d4be69221fbc6744058c9af5f24a68a59bda02cd1df0f70e5f2'
START = prior.START+prior.EXTRA
EXTRA = 2*weighted.STRIDE


def inputs(root, switch, clock, gate, entry):
    return prior.inputs(root, switch, clock, gate, entry)+[
        root/'src/x86_ready_set_v1.hepta', root/'src/x86_irq_preempt_user_v1.inc.hepta',
        weighted.lapic.SOURCE, weighted.SOURCE]


def weighted_stack(path):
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
    require(len(frames) == 19 and body.count('cr3') == 4 and 'iret' not in body,
            'AP function inventory')

    def depth(fn, path=()):
        require(fn in frames and fn not in path, 'unbounded AP calls')
        return frames[fn]+max([8]+[depth(child, path+(fn,)) for child in children[fn]])

    entry, irq = depth(roots['f9']), depth(roots['f10'])
    bound = irq+160
    require(max(entry, bound) < 65536, 'AP stack bound')
    return dict(setup=entry, callback=irq, irq_bound=bound, irq_slack=65536-bound)


def build_profile(work, compiler, sources, profile):
    layout, symbols, sites, meta = prior.build(work, compiler, sources[:-4])
    ready, user, timer, policy = sources[-4:]
    controllers = []
    mapped = {}
    for cpu in (1, 2):
        source = profile.POLICY.compose(cpu, ready, user, timer, profile.CALLBACK[cpu], policy)
        raw = run(compiler, input=source, env={'PATH': ''})
        require(digest(source) == profile.PROGRAM[cpu] and digest(raw) == profile.OBJECT[cpu] and
                raw == run(compiler, input=source, env={'PATH': ''}), 'weighted callback')
        obj = work/f'controller_w{cpu}.o'
        obj.write_bytes(raw)
        controllers.append(dict(cpu=cpu, program=digest(source), object_sha256=digest(raw),
                                **weighted_stack(obj)))
        mapped[cpu] = text_bytes(obj)
        run('objcopy', f'--prefix-symbols=ap{cpu}_', '--rename-section', f'.text=.ap{cpu}body',
            obj, work/f'body_w{cpu}.o')
    observer = handoff.once((work/'weighted.S').read_bytes(),
                            b'    emit fair_records,32768\n',
                            b'    emit fair_records,32768\n    emit ap_weight_log,4096\n')
    observer += b'.section .history,"aw",@nobits\nap_weight_log: .skip 4096\n'
    marker = b'    .fair_data 0x560000'
    linker = handoff.once((work/'weighted.ld').read_bytes(), marker,
                          b'    .history 0x55a000 (NOLOAD) : { *(.history) } :data\n'+marker)
    (work/'weighted_user.S').write_bytes(observer)
    (work/'weighted_user.ld').write_bytes(linker)
    exe = work/'weighted_user.elf'
    run('as', '--64', '--defsym', 'variant=0', 'weighted_user.S', '-o', 'weighted_user.o', cwd=work)
    run('ld', '-z', 'noexecstack', '-T', 'weighted_user.ld', 'weighted_user.o',
        'peer0.o', 'peer1.o', 'peer2.o', 'peer3.o', 'final.o', 'choice.o',
        'pool.o', 'dispatch.o', 'failure.o', 'completion.o', 'timer.o', 'roster.o', 'sync.o',
        'vector.o', 'switch.o', 'body_w1.o', 'body_w2.o', 'ap_irq.o', 'ap_entry.o', 'ap_link.o',
        'roots.o', 'leave_code.o', 'wipe_code.o', 'join_code.o',
        'linked_cpu.o', 'linked_charge.o', 'linked_wait.o', '-o', exe, cwd=work)
    require(not run('nm', '-u', exe), 'weighted guest unresolved calls')
    run('objcopy', '-O', 'elf32-i386', exe, work/profile.NAME)
    addresses = {line[2]: int(line[0], 16) for line in
                 map(str.split, run('nm', exe).decode().splitlines()) if len(line) == 3}
    section = handoff.section
    for name in ('.text', '.rodata', '.ap_irq', '.ap_entry', '.user', '.ap_link', '.roots',
                 '.leave', '.wipe', '.return_task', '.join', '.fair_cpu', '.fair_charge', '.fair_wait'):
        require(section(exe, name) == section(work/'weighted', name) == section(work/profile.NAME, name),
                'unchanged section '+name)
    for cpu in (1, 2):
        name = f'.ap{cpu}body'
        require(section(exe, name) == section(work/profile.NAME, name) == mapped[cpu], 'AP callback bytes')
    before = bytearray(section(work/'weighted', '.ap_start'))
    for table, function in (('startups', 'f9'), ('callbacks', 'f10')):
        for cpu in (1, 2):
            struct.pack_into('<Q', before, addresses[table]-0x180000+8*(cpu-1),
                             addresses[f'ap{cpu}_'+function])
    require(before == section(exe, '.ap_start') == section(work/profile.NAME, '.ap_start'), 'AP binding')
    require(section(exe, '.fair_fixture') == section(work/profile.NAME, '.fair_fixture'), 'observer load')
    meta['binding'].update(ap1_f10=profile.CALLBACK[1], ap2_f10=profile.CALLBACK[2], ap_weight_log=weighted.HISTORY)
    require(all(addresses[k] == v for k, v in meta['binding'].items()), 'AP relocation')
    meta['ap_controllers'] = controllers
    require(digest((work/profile.NAME).read_bytes()) == profile.IMAGE, 'weighted AP image')
    return layout, symbols, sites, meta


def build(work, compiler, sources):
    return build_profile(work, compiler, sources, sys.modules[__name__])


def check(raw, negative):
    before = prior.check(raw[:START], negative)
    actual = raw[START:]
    expected = b''.join(trace.PATHS[cpu][1] for cpu in (1, 2))
    require(actual == expected, 'AP weighted service log')
    altered = prior.prior.release.scrub_controls(actual, expected) if negative else 0
    overrides = sum(t[2] for t in trace.PATHS.values())
    return dict(ap_weight_mutations_refused=altered, ap_service_grants=trace.INTERRUPTS,
                ap_wait_overrides=overrides, ap_continuations=trace.INTERRUPTS-128,
                ap_nice_zero=190, ap_nice_ten=64, **before)


if __name__ == '__main__':
    campaign.main(sys.modules[__name__])
