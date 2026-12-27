#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Service two independent CPL3 timer sources on the same halted AP."""
from pathlib import Path
import re
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent/'tools')]
import compose_x86_smp_idle_pair as idle
import test_x86_smp_idle_worker as single
import test_x86_smp_user_migrate as prior
import x86_smp_user_policy_profile as policy
from test_x86_smp_stack_pool import digest, require, run, text_bytes
from test_x86_smp_user_handoff import once, section
from x86_smp_weighted_trace import APTrace

NAME = 'idle_pair'
SCOPE = 'Independent AP1 and AP2 timers route two generation-checked jobs to a halted AP3'
START, EXTRA = prior.START+prior.EXTRA, 8448
BASELINE = single.IMAGE
IMAGE = '05cdba474305a21c044861192bd71a571217d5a9a325335bf1519ecaff31f158'
CALLBACK = {1: 0x157ca7, 2: 0x167cb8, 3: 0x17ccf5}
PROGRAM = {
    1: '5084552f0c569fa3542bb334c6e6999a680b26795e48577a9edcc17fa009339e',
    2: 'ba350152808788a10aac8a7e913e723896cec2e6f0e12c9e180b9ba6e500e91c',
    3: '08b1352a66200eb48af0bfadc437502d181f1dd69037d7a05f41d185215d1dbb',
}
OBJECT = {
    1: '4d1edfd973856658b2c15647f71c1545f3112d6f4bad53a2a820242e17c431d4',
    2: '900ecee2a51bbc4fe665b9e7a17f7ee636e2bba045733638100ea2811682fb8f',
    3: '2686036c66ccaaf5e101d743fbc12406bb5605ee001f0270f71c90fc284674aa',
}


def inputs(root, switch, clock, gate, entry):
    return single.inputs(root, switch, clock, gate, entry)+[
        idle.PAIR, HERE/'fixtures/x86_smp_idle_pair.S']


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
    require(len(frames) == 45 and body.count('cr3') == 0 and 'iret' not in body,
            'AP function inventory')

    def depth(fn, path=()):
        require(fn in frames and fn not in path, 'unbounded AP calls')
        return frames[fn]+max([8]+[depth(child, path+(fn,)) for child in children[fn]])

    depth_main = max(depth(roots[f'f{i}']) for i in (0, 1, 3, 4))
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
                    b'    emit idle_base,128\n    emit second_ready,4096\n    emit second_base,128\n    mov $16,%eax\n')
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
    parent = sources[:-9]
    layout, symbols, sites, meta = single.build(work, compiler, sources[:-2])
    ready, user, timer, timed = parent[-6:-2]
    selector, update, ipi, wait, worker, dispatch, _, pair, fixture = sources[-9:]
    programs = [idle.compose(cpu, ready, user, timer, timed, wait, ipi, dispatch, CALLBACK[cpu])
                for cpu in (1, 2)]
    programs.append(idle.worker(ready, selector, update, ipi, worker, pair))
    objects, controllers = [], []
    for cpu, data in enumerate(programs, 1):
        obj = work/f'controller_idle{cpu}.o'
        raw = run(compiler, input=data, env={'PATH': ''})
        require(digest(data) == PROGRAM[cpu] and digest(raw) == OBJECT[cpu]
                and raw == run(compiler, input=data, env={'PATH': ''}), 'idle callback')
        obj.write_bytes(raw)
        objects.append(obj)
        bound = worker_stack(obj) if cpu == 3 else policy.stack_bound(obj, 23)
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
    require(code == section(work/NAME, '.idle_asm') and code[0xeb:0xee] == b'\xfb\xf4\xfa',
            'uninterrupted STI, HLT, CLI')
    require(section(exe, '.fair_fixture') == section(work/NAME, '.fair_fixture'), 'reporter load')
    meta['binding'].update(ap1_f10=CALLBACK[1], ap2_f10=CALLBACK[2], idle_f2=CALLBACK[3],
                           idle_actor=0x17f000, idle_delivered=0x17f0ed, resumed_a=0x17f176, resumed_b=0x17f1c1,
                           idle_ready=0x5a0000, second_ready=0x5b0000, second_base=0x5b4000,
                           irq_enter=0x14d608,
                           idle_base=0x5a4000, idle_top=0x5a8000)
    del meta['binding']['idle_slot'], meta['binding']['idle_resumed']
    require(all(labels[k] == v for k, v in meta['binding'].items()), 'worker layout')
    meta['ap_controllers'] = controllers
    require(digest((work/NAME).read_bytes()) == IMAGE, 'idle worker image')
    return layout, symbols, sites, meta


GPRS = b'R15 R14 R13 R12 R11 R10 R9 R8 RBP RDI RSI RDX RCX RBX RAX RIP CS RFL RSP SS'.split()
IDLE_EVENT = (rb'^Servicing hardware INT=0x3[34]\n *(\d+): v=(3[34]) e=0000 i=0 cpl=0 '
              rb'IP=0018:000000000017f0ed pc=000000000017f0ed SP=0010:0000000000485ff0 '
              rb'env->regs\[R_EAX\]=0000000000000000\n(?:[^\n]*\n){19}EFER=0000000000000d00\n')


def interrupt_frame(body):
    for key in (b'RIP=000000000017f0ed RFL=00000246 [---Z-P-] CPL=0 II=0 A20=1 SMM=0 HLT=0',
                b'GS =0000 00000000005b0c00', b'GDT=     0000000000100170 0000001f',
                b'IDT=     0000000000406800 000003ff', b'TR =0000 0000000000000000',
                b'CR0=e0010011 CR2=0000000000000000 CR3=0000000000442000 CR4=00000020'):
        require(body.count(key) == 1, 'idle descriptors')
    fields = re.findall(rb'\b([A-Z][0-9A-Z]*) ?=([0-9a-f]+)\b', body)
    require(all(sum(k == name for k, _ in fields) == 1 for name in GPRS), 'idle registers')
    values = {k: int(v, 16) for k, v in fields}
    frame = [values[k] for k in GPRS]
    require(frame[8] == 3 and frame[14:] == [0, 0x17f0ed, 0x18, 0x246, 0x485ff0, 0x10],
            'idle instruction, mode or stack')
    frame[17] |= 0x10000
    return frame


def split_idle(log):
    events = list(re.finditer(rb'^ *(\d+): v=(\w\w) ', log, re.M))
    require(len(events) == log.count(b'v=') == 115+prior.TRACE.events+2 and
            all(int(e[1]) == i for i, e in enumerate(events)), 'global event stream')
    rows = list(re.finditer(IDLE_EVENT, log, re.M))
    require(len(rows) == 2 and {row[2] for row in rows} == {b'33', b'34'}, 'two post-HLT deliveries')
    frames, deadlines = {}, {}
    for row in rows:
        seq = int(row[1])
        cpu = int(row[2])-32
        arrivals = [int(e[1]) for e in events[115:] if int(e[2], 16) == 48+cpu]
        require(len(arrivals) == len(prior.timed.PATHS[cpu][0]) and arrivals[6] < seq and
                [int(e[1]) for e in events[115:] if e[2] == row[2]] == [seq], 'timer and IPI order')
        require(row[0].startswith(f'Servicing hardware INT=0x{32+cpu}\n'.encode()), 'vector marker')
        frames[cpu] = interrupt_frame(row[0])
        deadlines[cpu] = [arrivals[6], seq]

    def rebase(match):
        i = int(match[1])
        return str(i-sum(int(row[1]) < i for row in rows)).encode().rjust(6)+b': v='

    rest = re.sub(IDLE_EVENT, b'', log, flags=re.M)
    filtered = re.sub(rb'^ *(\d+): v=', rebase, rest, flags=re.M)
    return filtered, frames, deadlines


class PairTrace(APTrace):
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
        stats.update(wake_deadlines=deadlines, service_order=list(frames))
        self.pending = frames
        return tasks, stats, altered, words, traces


TRACE = PairTrace(prior.timed.PATHS, CALLBACK)


def worker_record(cpu, frame):
    worker = bytearray(single.EXTRA)
    base = 0x590000+cpu*0x10000
    struct.pack_into('<Q', worker, 0, 0x3000180)
    struct.pack_into('<4Q', worker, 512, 3, base+0x4000, base+0x8000, base+0x7fb8)
    struct.pack_into('<Q', worker, 0xa18, 72)
    marker = 0x123456abcdef0102 if cpu == 1 else 0x123456abcdef0201
    resume = 0x17f176 if cpu == 1 else 0x17f1c1
    struct.pack_into('<11Q', worker, 0xc00, CALLBACK[3], 0x2000101, 0x2000100, 0x3040100,
                     base+0x7fb8, 0x485f50, base+0x7fb8, 0x485fb8, base+0x7ff0, base+0x7ff0, marker)
    struct.pack_into('<20Q', worker, 0xc60, *frame)
    struct.pack_into('<7Q', worker, 0xd00, 0, 0, 0, marker, 0, 0, resume)
    struct.pack_into('<Q', worker, 0x1000, 0x5a11c0de)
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
    # Record the APIC priority and any queued request just before opening
    # delivery again. Only the other job's vector can still be pending.
    first, second = frames
    deferred = 0
    for cpu in (first, second):
        offset = (cpu-1)*single.EXTRA+0xd58
        receipt, = struct.unpack_from('<Q', raw, START+offset)
        pending = receipt & 0xffffffff
        allowed = (0, 1 << (18+second)) if cpu == first else (0,)
        require(receipt >> 32 == 0x30 and pending in allowed, 'TPR or pending vector')
        struct.pack_into('<Q', worker, offset, receipt)
        deferred += int(pending != 0)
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
                idle_ipis=2, idle_halts=2, idle_switches=8, idle_resumes=2, idle_retirements=2,
                idle_invalid_routes=4, idle_wrong_or_duplicate_wakes=4, idle_stale_saves=2,
                idle_wrong_or_stale_selects=4, idle_refused_claims=6, idle_terminal_refusals=4,
                early_gate_removal_refused=1, pending_at_reopen=deferred, ap1_first=int(next(iter(frames)) == 1),
                **counts, **original)


if __name__ == '__main__':
    prior.campaign.main(sys.modules[__name__])
