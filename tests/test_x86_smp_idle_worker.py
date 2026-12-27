#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Wake a suspended kernel worker on a halted AP from an independent CPL3 timer."""
from pathlib import Path
import re
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent/'tools')]
import compose_x86_smp_idle_worker as idle
import test_x86_smp_user_migrate as prior
import x86_smp_user_policy_profile as policy
from test_x86_smp_stack_pool import digest, require, run, text_bytes
from test_x86_smp_user_handoff import once, section
from x86_smp_weighted_trace import APTrace

NAME = 'idle_worker'
SCOPE = 'Asynchronous AP1 timer handoff to halted AP3 with local AP1/AP2 user scheduling'
START, EXTRA = prior.START+prior.EXTRA, 4224
BASELINE = prior.IMAGE
IMAGE = '9dea729c5f28a944337e54ca38e083c06765c1da4c61889f064862d7c51b462f'
CALLBACK = {1: 0x157ca7, 2: 0x166de8, 3: 0x179254}
PROGRAM = {
    1: '5084552f0c569fa3542bb334c6e6999a680b26795e48577a9edcc17fa009339e',
    2: 'c0fa0fee928af777d89d66adebf779014be62c89a8ddf52ac150491d34f5b86f',
    3: '32e38ae7b992b006a15727194324cf24ed2454f47a9d8d6afc383e28d93e465f',
}
OBJECT = {
    1: '4d1edfd973856658b2c15647f71c1545f3112d6f4bad53a2a820242e17c431d4',
    2: '3b1a068ea71ee1267b543be2046902a596e8a97eac26f879e0c5fbbdfab364f6',
    3: 'a19c03b21f608097553aef687aa76592c2bf9c2e84e2ac2dd4bfd2c8ab71ca00',
}


def inputs(root, switch, clock, gate, entry):
    extra = [HERE.parent/'src'/name for name in (
        'x86_task_stack_selector_v1.hepta', 'x86_task_stack_update_v1.hepta',
        'x86_pool_ipi_v1.inc.hepta', 'x86_smp_user_blocked_v1.inc.hepta')]
    return prior.inputs(root, switch, clock, gate, entry)+extra+[
        idle.WORKER, idle.DISPATCH, HERE/'fixtures/x86_smp_idle_worker.S']


def worker_stack(path):
    body = run('objdump', '-d', '-M', 'intel', '--no-show-raw-insn', path).decode()
    code = [(int(pc, 16), ' '.join(op.split())) for pc, op in
            re.findall(r'^ *([0-9a-f]+):\s+([^\n]+)', body, re.M)]
    roots = {label: int(addr, 16) for addr, label in re.findall(
        r'^([0-9a-f]+) <(f[0-3])>:', body, re.M)}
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
    require(len(frames) == 35 and body.count('cr3') == 0 and 'iret' not in body,
            'AP function inventory')

    def depth(fn, path=()):
        require(fn in frames and fn not in path, 'unbounded AP calls')
        return frames[fn]+max([8]+[depth(child, path+(fn,)) for child in children[fn]])

    depth_main = max(depth(roots[f'f{i}']) for i in (0, 1, 3))
    depth_irq = depth(roots['f2'])
    bound = 16+max(depth_main, depth_irq+160)
    require(bound < 65536-128, 'AP3 stack guard')
    return dict(setup=depth_main, callback=depth_irq, peak=bound, slack=65536-128-bound)


def link(work, fixture, objects):
    for cpu, obj in enumerate(objects, 1):
        symbol = f'ap{cpu}_' if cpu != 3 else 'idle_'
        section = f'.ap{cpu}body' if cpu != 3 else '.idle_body'
        run('objcopy', '--prefix-symbols='+symbol, '--rename-section', '.text='+section,
            obj, work/f'idle{cpu}.o')
    observer = once((work/'migrate.S').read_bytes(),
                    b'observer:\n    call synchronize\n',
                    b'observer:\n    call idle_actor\n')
    observer = once(observer, b'    emit fair_records,32768\n    mov $16,%eax\n',
                    b'    emit fair_records,32768\n    emit idle_ready,4096\n'
                    b'    emit idle_base,128\n    mov $16,%eax\n')
    (work/'idle.S').write_bytes(observer+b'\n'+fixture)
    linker = (work/'migrate.ld').read_bytes()
    for i, origin in enumerate([0x182000, 0x188000], 1):
        linker = once(linker, f'    .ap{i}body {origin:#x} : {{ *(.ap{i}body) }} :text\n'.encode(), b'')
    marker = b'    .ap_start 0x180000'
    linker = once(linker, marker, b'''    .ap1body 0x150000 : { *(.ap1body) } :text
    .ap2body 0x160000 : { *(.ap2body) } :text
    .idle_body 0x170000 : { *(.idle_body) } :text
    .idle_asm 0x17f000 : { *(.idle_asm) } :text
'''+marker)
    end = b'    ASSERT(. <= 0x600000'
    linker = once(linker, end, b'    .idle_data 0x5a0000 (NOLOAD) : { *(.idle_data) } :data\n'+end)
    (work/'idle.ld').write_bytes(linker)
    run('as', '--64', '--defsym', 'variant=0', 'idle.S', '-o', 'idle.o', cwd=work)
    exe = work/'idle.elf'
    run('ld', '-z', 'noexecstack', '-T', 'idle.ld', 'idle.o',
        'peer0.o', 'peer1.o', 'peer2.o', 'peer3.o', 'final.o', 'choice.o',
        'pool.o', 'dispatch.o', 'failure.o', 'completion.o', 'timer.o', 'roster.o', 'sync.o',
        'vector.o', 'switch.o', 'idle1.o', 'idle2.o', 'idle3.o', 'ap_irq.o', 'ap_entry.o', 'ap_link.o',
        'roots.o', 'leave_code.o', 'wipe_code.o', 'join_code.o', 'linked_cpu.o',
        'linked_charge.o', 'linked_wait.o', 'handover.o', '-o', exe, cwd=work)
    require(not run('nm', '-u', exe), 'unresolved idle worker')
    run('objcopy', '-O', 'elf32-i386', exe, work/NAME)
    return exe, {line[2]: int(line[0], 16) for line in
                 map(str.split, run('nm', exe).decode().splitlines()) if len(line) == 3}


def build(work, compiler, sources):
    parent = sources[:-7]
    layout, symbols, sites, meta = prior.build(work, compiler, parent)
    ready, user, timer, timed = parent[-6:-2]
    selector, update, ipi, wait, worker, dispatch, fixture = sources[-7:]
    programs = [idle.compose(cpu, ready, user, timer, timed, wait, ipi, dispatch, CALLBACK[cpu])
                for cpu in (1, 2)]
    programs.append(idle.worker(ready, selector, update, ipi, worker))
    objects, controllers = [], []
    for cpu, data in enumerate(programs, 1):
        obj = work/f'controller_idle{cpu}.o'
        raw = run(compiler, input=data, env={'PATH': ''})
        require(digest(data) == PROGRAM[cpu] and digest(raw) == OBJECT[cpu]
                and raw == run(compiler, input=data, env={'PATH': ''}), 'idle callback')
        obj.write_bytes(raw)
        objects.append(obj)
        bound = worker_stack(obj) if cpu == 3 else policy.stack_bound(obj, {1: 23, 2: 20}[cpu])
        controllers.append(dict(cpu=cpu, program=digest(data), object_sha256=digest(raw), **bound))
    exe, labels = link(work, fixture, objects)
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
    require(code == section(work/NAME, '.idle_asm') and code[0x5f:0x62] == b'\xfb\xf4\xfa',
            'uninterrupted STI, HLT, CLI')
    require(section(exe, '.fair_fixture') == section(work/NAME, '.fair_fixture'), 'reporter load')
    meta['binding'].update(ap1_f10=CALLBACK[1], ap2_f10=CALLBACK[2], idle_f2=CALLBACK[3],
                           idle_actor=0x17f000, idle_delivered=0x17f061, idle_resumed=0x17f0c9,
                           idle_ready=0x5a0000, idle_slot=0x5a0c00,
                           idle_base=0x5a4000, idle_top=0x5a8000)
    require(all(labels[k] == v for k, v in meta['binding'].items()), 'worker layout')
    meta['ap_controllers'] = controllers
    require(digest((work/NAME).read_bytes()) == IMAGE, 'idle worker image')
    return layout, symbols, sites, meta


GPRS = b'R15 R14 R13 R12 R11 R10 R9 R8 RBP RDI RSI RDX RCX RBX RAX RIP CS RFL RSP SS'.split()
IDLE_EVENT = (rb'^Servicing hardware INT=0x33\n *(\d+): v=33 e=0000 i=0 cpl=0 '
              rb'IP=0018:000000000017f061 pc=000000000017f061 SP=0010:0000000000485ff0 '
              rb'env->regs\[R_EAX\]=0000000000000000\n(?:[^\n]*\n){19}EFER=0000000000000d00\n')


def split_idle(log):
    # Check the unmodified, globally numbered raw log before giving a projection
    # without the AP3 interrupt to the existing two-AP validator.
    events = list(re.finditer(rb'^ *(\d+): v=(\w\w) ', log, re.M))
    require(len(events) == log.count(b'v=') == 115+prior.TRACE.events+1 and
            all(int(e[1]) == i for i, e in enumerate(events)), 'global event stream')
    rows = list(re.finditer(IDLE_EVENT, log, re.M))
    require(len(rows) == 1, 'post-HLT delivery')
    row = rows[0]
    seq = int(row[1])
    arrivals = [int(e[1]) for e in events[115:] if e[2] == b'31']
    require(len(arrivals) == len(prior.timed.PATHS[1][0]) and arrivals[6] < seq and
            [int(e[1]) for e in events[115:] if e[2] == b'33'] == [seq], 'async delivery order')
    body = row[0]
    for key in (b'RIP=000000000017f061 RFL=00000246 [---Z-P-] CPL=0 II=0 A20=1 SMM=0 HLT=0',
                b'GS =0000 00000000005a0c00', b'GDT=     0000000000100170 0000001f',
                b'IDT=     0000000000406800 000003ff', b'TR =0000 0000000000000000',
                b'CR0=e0010011 CR2=0000000000000000 CR3=0000000000442000 CR4=00000020'):
        require(body.count(key) == 1, 'idle descriptors')
    fields = re.findall(rb'\b([A-Z][0-9A-Z]*) ?=([0-9a-f]+)\b', body)
    require(all(sum(k == name for k, _ in fields) == 1 for name in GPRS), 'idle registers')
    values = {k: int(v, 16) for k, v in fields}
    frame = [values[k] for k in GPRS]
    require(frame[8] == 3 and frame[14:] == [0, 0x17f061, 0x18, 0x246, 0x485ff0, 0x10],
            'idle instruction, mode or stack')
    frame[17] |= 0x10000

    def rebase(match):
        return str(int(match[1])-1).encode().rjust(6)+b': v='

    rest = re.sub(rb'^ *(\d+): v=', rebase, log[row.end():], flags=re.M)
    return log[:row.start()]+rest, frame, seq, arrivals[6]


class IdleTrace(APTrace):
    pending = None

    def validate(self, raw, log, layout, symbols, sites, negative):
        require(self.pending is None, 'missing worker validation')
        normal, frame, ordinal, sent = split_idle(log)
        tasks, stats, altered, words, traces = super().validate(raw, normal, layout, symbols, sites, negative)
        if negative:
            for needle, bad in [(b'IP=0018:000000000017f061', b'IP=0018:000000000017f060'),
                                (b'GS =0000 00000000005a0c00', b'GS =0000 00000000005a0c08'),
                                (f'{ordinal}: v=33'.encode(), f'{ordinal-1}: v=33'.encode()),
                                (b'SP=0010:0000000000485ff0', b'SP=0010:0000000000485fe8')]:
                changed = log.replace(needle, bad, 1)
                require(changed != log, 'missing AP3 mutation')
                try:
                    split_idle(changed)
                except ValueError:
                    traces += 1
                else:
                    raise ValueError('altered AP3 delivery accepted')
        stats.update(ap1_seventh=sent, idle_event=ordinal)
        self.pending = frame
        return tasks, stats, altered, words, traces


TRACE = IdleTrace(prior.timed.PATHS, CALLBACK)


def check(raw, negative):
    require(TRACE.pending is not None, 'worker frame missing')
    frame, TRACE.pending = TRACE.pending, None
    timed = prior.timed
    original = prior.kernel.check(raw[:timed.START], negative)
    log = bytearray(b''.join(timed.PATHS[cpu][1] for cpu in (1, 2)))
    for cpu in (1, 2):
        marked = 0x2000101 | ((cpu+1) << 16)
        struct.pack_into('<7Q', log, (cpu-1)*2048+1672, marked, *([0x2000101]*5), 0x2000100)
    kernel, counts = prior.reference()
    worker = bytearray(EXTRA)
    struct.pack_into('<Q', worker, 0, 0x3000180)
    struct.pack_into('<4Q', worker, 512, 3, 0x5a4000, 0x5a8000, 0x5a7fb8)
    struct.pack_into('<Q', worker, 0xa18, 72)
    marker = 0x123456abcdef0102
    struct.pack_into('<12Q', worker, 0xc00, CALLBACK[3], 0x2000101, 0x2000100, 0x3040100,
                     0x5a7fb8, 0x485f50, 0x5a7fb8, 0x485fb8, 0x5a7ff0, 0x5a7ff0, marker, 1)
    struct.pack_into('<20Q', worker, 0xc60, *frame)
    struct.pack_into('<7Q', worker, 0xd00, 0, 0, 0, marker, 0, 0, 0x17f0c9)
    struct.pack_into('<Q', worker, 0x1000, 0x5a11c0de)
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
                idle_ipis=1, idle_halts=1, idle_switches=4, idle_resumes=1, idle_retirements=1,
                idle_invalid_routes=2, idle_wrong_or_duplicate_wakes=2, idle_stale_saves=1,
                idle_wrong_or_stale_selects=2, idle_refused_claims=3, idle_terminal_refusals=2,
                **counts, **original)


if __name__ == '__main__':
    prior.campaign.main(sys.modules[__name__])
