#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Single-process scheduling behind the existing on-disk init path, opt-in only."""
import argparse
from fractions import Fraction
from hashlib import sha256
import json
import lzma
import os
from pathlib import Path
import re
import socket
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/'tools'))
import compose_disk_init_timed_pair as composer

COMPILER = 'b19fe9a9388a8f1fee38dda4549a7728ec88265d6cc51a571737afeb7e190a78'
QEMU = 'ba9d5121c0ad3c35f9f19bbdf9af34c22cc12c69a97d1c7192c8c8ce1deeaea6'
PINS = {
    'runtime.S': 'f6b7ed3d7cfb9de52354be979fbdbe641915420b65049f3eab8c6f4a57de6e99',
    'runtime.ld': '3e985812a4df4983706843a5b4f21566025ba3ca3b77e3aa392eb26bb2aeccaf',
    'old': 'bf6e54b2d58f76bb21683307257cfa5f08bb19613bd854569277b74e3e96c731',
    'old.elf': '35a1818b2d2caf309d621166d40566fb0cc2f428a51bf2318133aa31be7f1dbe',
    'scheduler.ld': '7906f6f9281ee2eea835351f462004c4e2ed92568e326506fd3d5438fffd70da',
    'pair.elf': 'fa3438d3bd29f244f900c77fbb8f9f1d693f7e40cb2263155b8aeb144cbaa70d',
    'pair': '20097334029b552f1e6dbdfa70f88af2cce3ad37cc4f0e7d62a145f493aa5d68',
    'job.bin': '02c4d021ac09726ff21121ba31ba16a7923cc858067dd12abd6b6136901e9249',
    'timer.hepta': 'b6ac9517bbfe03096d3619ef28e291cd5a81ec507d5649823abca3da92f915a5',
    'timer.raw.o': '9b67ee0a65a05da66d7ff8def3644644b7267813d0a04a40d0f8fd590b16206e',
    'timer.o': 'bf9156649762dc082cdaebc7536752bf5a435f7b2075bf71450236aac4782a3f',
    'reject.bin': '8a5b4fcabfdb778b84c06b1ab9788f90d0b51bf61a73e3eeee06688460f2e75a',
}
AREAS = [(0x400070, 32), (0x4c10d0, 32), (0x4c1500, 32)]
AREAS += [(0x4d1700+512*i, 32 if i == 4 else 64) for i in range(5)]
SYMBOLS = dict(runtime_state=0x400070, irq_stack=0x481000, irq_top=0x4c1000,
               irq_state=0x4c1500, fault_record=0x4c10d0, process_halt=0x100528,
               pml4=0x41f000, native_disk_init_timer_irq=0x23f920,
               native_disk_init_irq_user=0x235c68, exec_start_late_end=0x4d16b8,
               __kernel_end=0x4d2000)


def require(check, reason):
    if not check:
        raise ValueError(reason)


def run(*args, **kwargs):
    return subprocess.run(args, check=True, stdout=subprocess.PIPE, **kwargs).stdout


def digest(blob):
    return sha256(blob).hexdigest()


def stack_bound(path, functions):
    body = run('objdump', '-d', '-M', 'intel', '--no-show-raw-insn', path).decode()
    code = [(int(pc, 16), ' '.join(op.split())) for pc, op in
            re.findall(r'^ *([0-9a-f]+):\s+([^\n]+)', body, re.M)]
    roots = {label: int(addr, 16) for addr, label in re.findall(
        r'^([0-9a-f]+) <(f0)>:', body, re.M)}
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
    require(len(frames) == functions and body.count('cr3') == 0 and 'iret' not in body,
            'timer function inventory')

    def depth(fn, path=()):
        require(fn in frames and fn not in path, 'unbounded timer calls')
        return frames[fn]+max([8]+[depth(child, path+(fn,)) for child in children[fn]])

    bound = depth(roots['f0']) + 160
    require(bound < SYMBOLS['irq_top']-SYMBOLS['irq_stack'], 'timer stack budget')
    return bound


def build(root, work, compiler):
    require(digest(compiler.read_bytes()) == COMPILER, 'kernel-tlb compiler')
    _, objects, script = boot.inputs(work)
    require(len(objects) == 102 and objects[44].name == '044-named.o', 'base archive')
    jobs = list(objects[:101])
    files = [root/'src/disk_init_timer_irq.hepta', root/'src/x86_ready_set_v1.hepta',
             root/'src/x86_irq_preempt_user_v1.inc.hepta', HERE.parent/'src/x86_smp_user_timed_v1.inc.hepta',
             HERE.parent/'src/x86_smp_user_blocked_v1.inc.hepta', HERE.parent/'src/disk_init_timed_pair_v1.inc.hepta']
    program = composer.compose(*[path.read_bytes() for path in files])
    (work/'timer.hepta').write_bytes(program)
    (work/'runtime.S').write_bytes((root/'arch/x86_64/disk_init_boot.S').read_bytes())
    run('cc', '-m64', '-c', '-nostdlib', '-fno-pie', 'runtime.S', '-o', 'runtime.o', cwd=work)
    marker = b'        . = ALIGN(4096);\n        __kernel_end'
    reserve = b'        . = ALIGN(256);\n        task_work = .;\n        . += 2304;\n        task_end = .;\n'
    (work/'scheduler.ld').write_bytes(composer.once(script.read_bytes(), marker, reserve+marker))
    for image, source, linker in [('old', files[0].read_bytes(), script), ('pair', program, 'scheduler.ld')]:
        obj = run(compiler, cwd=work, input=source, env={'PATH': ''})
        (work/'timer.raw.o').write_bytes(obj)
        run('objcopy', '--redefine-sym', 'f0=native_disk_init_timer_irq', 'timer.raw.o', 'timer.o', cwd=work)
        if image == 'old':
            require((work/'timer.o').read_bytes() == jobs[44].read_bytes(), 'object 44 rebuild')
        else:
            jobs[44] = work/'timer.o'
        run('ld', '-nostdlib', '-z', 'noexecstack', '-z', 'max-page-size=0x1000', '-T', linker,
            '-o', image+'.elf', 'runtime.o', *jobs, cwd=work)
        run('objcopy', '-O', 'elf32-i386', image+'.elf', image, cwd=work)
        syms = {s: int(a, 16) for a, s in re.findall(r'^([0-9a-f]+) . (\w+)$',
                run('nm', work/(image+'.elf')).decode(), re.M)}
        expected = dict(SYMBOLS)
        if image == 'old':
            expected.update(native_disk_init_timer_irq=0x2396fd)
        else:
            expected.update(task_work=0x4d1700, task_end=0x4d2000)
        require(expected.items() <= syms.items(), 'disk layout')
    raw = {}
    for refuse, name in enumerate(['job', 'reject']):
        run('as', '--64', '--defsym', f'refuse={refuse}', HERE/'fixtures/disk_init_timed_pair.S',
            '-o', name+'.o', cwd=work)
        run('objcopy', '-O', 'binary', '-j', '.text', name+'.o', name+'.bin', cwd=work)
        raw[name] = disk(init_elf((work/(name+'.bin')).read_bytes()))
    for path, pin in PINS.items():
        require(digest((work/path).read_bytes()) == pin, 'input or output drift '+path)
    return raw, stack_bound(work/'timer.raw.o', 19)


def launch(qemu, kernel, raw_disk, board, folder, limit=120):
    folder.mkdir(exist_ok=False)
    image, trace = folder/'ext2.img', folder/'interrupts.log'
    image.write_bytes(raw_disk)
    parent, child = socket.socketpair()
    args = qemu_args(qemu, board, kernel, image)
    args += ['-chardev', 'socket,id=qmp,fd='+str(child.fileno()), '-mon', 'chardev=qmp,mode=control',
             '-icount', 'shift=3,align=off,sleep=on', '-d', 'int', '-D', str(trace)]
    (folder/'command.json').write_text(json.dumps(args)+'\n')
    started = time.monotonic_ns()
    monitor = proc = None
    try:
        with (folder/'qemu.log').open('wb') as f:
            proc = subprocess.Popen(args, stdout=f, stderr=f, pass_fds=(child.fileno(),))
        child.close()
        monitor = QMP(parent, folder/'qmp.jsonl')
        deadline = time.monotonic()+limit
        while time.monotonic() < deadline:
            time.sleep(0.15)
            state = monitor.physical(0x400070, 32)
            if not state[15] and state[2] != 16:
                continue
            monitor.command('stop')
            registers = monitor.human('info registers')
            if 'HLT=1' in registers and 'SMM=0' in registers:
                break
            monitor.command('cont')
        else:
            raise TimeoutError('disk init did not halt')
        require(monitor.command('query-status')['running'] is False, 'not paused')
        for address, count in AREAS:
            monitor.physical(address, count)
        monitor.command('quit')
        require(proc.wait(timeout=10) == 0, 'guest error')
    finally:
        if proc is not None and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
        if monitor:
            monitor.close()
        child.close()
        parent.close()
    finished = time.monotonic_ns()
    require(image.read_bytes() == raw_disk and not (folder/'qemu.log').read_bytes(), 'disk or QEMU drift')
    return dict(started_ns=started, finished_ns=finished)



def setup(root):
    global boot, QMP, bound_journal, physical_words, strict_json, qemu_args, init_elf, disk
    sys.path[:0] = [str(root/'tools'), str(root/'tests')]
    import build_disk_init_boot_observe as boot
    from disk_init_boot_observe_fixture import qemu_args, init_elf, disk
    from disk_init_strict_qmp_transport import QMP, bound_journal, physical_words, strict_json
    os.environ.setdefault('HEPTA_QMP_STARTUP_SECONDS', '45')


def schedule():
    weights = (1024, 110)
    service = [0, 0]
    waits = [0, 0]
    switches = forced = current = deadline = 0
    slots, records = [], []
    while switches < 16:
        slots.append(current)
        now = len(slots)
        service[current] += 1
        waits[current] = 0
        other = 1-current
        if not deadline:
            waits[other] += 1
        waking = deadline == now
        if now == 1:
            require(current == 0, 'first job')
            deadline = now+6
        if waking:
            deadline = 0
        available = [1] if deadline else [0, 1]
        scores = [Fraction(1024*t, w) for t, w in zip(service, weights)]
        centre = (sum(scores[i]*weights[i] for i in available)/
                  sum(weights[i] for i in available))
        due = [(scores[i]+Fraction(1024, weights[i]), i)
               for i in available if scores[i] <= centre]
        selected = min(due)[1]
        change = other in available and waits[other] >= 3 and selected != other
        if change:
            selected = other
            forced += 1
        switches += int(selected != current)
        current = selected
        records.append(struct.pack('<BBBBI', *service, waits[1-current], switches,
                                   change | (deadline << 1) | (waking << 9)))
        require(len(slots) <= 160, 'service overflow')
    require(service == [22, 13] and slots[:8] == [0]+[1]*6+[0], 'timed grants')
    return slots, records[-1]+b''.join(records), forced


SLOTS, RECORDS, FORCED = schedule()
RUNTIME = [0x3154494e494b4448, 1, 16, 0, 2, 1, 1, 1, 2, 1, 5, 5, 1, 1, 1, 0, 1, 0, 1, 0,
           0x1100, 0x40000100, 0x40002f40, 0x480f20, 0x480f60, 0x480f60, 5, 42, 60, 0x43d000, 1, 0]
REGS = 'R15 R14 R13 R12 R11 R10 R9 R8 RBP RDI RSI RDX RCX RBX RAX RIP CS RFL RSP SS'.split()


def registers(text):
    fields = re.findall(r'\b([A-Z][0-9A-Z]*) ?=([0-9a-f]+)\b', text)
    values = {k: int(v, 16) for k, v in fields}
    require(all(sum(k == name for k, v in fields) == 1 for name in REGS), 'incomplete register dump')
    require(dict(TR=0x20, EFER=0xd01, CR0=0x80010011, CR2=0, CR3=0x41f000,
                 CR4=0x20, SMM=0, II=0, A20=1).items() <= values.items() and
            'TR =0020 0000000000426000 00000067 00008900' in text and
            'IDT=     0000000000425000 00000fff' in text and
            'GDT=     0000000000400000 00000047' in text, 'descriptor state')
    return values


def frames(trace, admitted):
    marker = 'Servicing hardware INT=0x20\n'
    n = len(SLOTS) if admitted else 4
    require(trace.count('Servicing hardware INT=') == trace.count('v=') == trace.count(marker) == n
            and 'check_exception' not in trace and 'Triple fault' not in trace, 'delivery count')
    counters = [0, 0]
    saved = [None, None]
    for i, body in enumerate(trace.split(marker)[1:]):
        rows = body.splitlines()
        require(len(rows) == 21, 'event size')
        cpu = registers(body)
        slot = SLOTS[i] if admitted else 0
        ip = cpu['RIP']
        offsets = (0, 3, 7, 10) if admitted else (0, 3, 7, 14)
        identify = slot+0x101 if admitted else 0x103
        sp = 0x40006ff0+slot*4096
        result = 1-slot
        expected = (f'{i:6}: v=20 e=0000 i=0 cpl=3 IP=0043:{ip:016x} pc={ip:016x} '
                    f'SP=003b:{sp:016x} env->regs[R_EAX]={result:016x}')
        require(rows[0] == expected and ip-0x40000180 in offsets and
                cpu['CPL'] == 3 and cpu['HLT'] == 0 and 'GS =0000 0000000000000000' in body,
                'interrupt provenance')
        require(cpu['R14'] > counters[slot] and cpu['RFL'] & ~0x8d5 == 0x202, 'progress or flags')
        counters[slot] = cpu['R14']
        frame = [identify, counters[slot], 0, 0, result*0x202, 0, 0, 0, 0, 0, 0, 0,
                 result*0x40000107, 0, result, ip, 0x43, cpu['RFL'], sp, 0x3b]
        require([cpu[k] for k in REGS] == frame, 'user register identity')
        frame[17] |= 1 << 16  # resume flag in the pushed hardware frame
        saved[slot] = frame
    return saved, frame


def snapshot(areas, cpu_text, trace, admitted):
    runtime, faults, irq, *pages = areas
    saved, last = frames(trace, admitted)
    count = len(SLOTS) if admitted else 4
    require(runtime == RUNTIME and faults == [0]*32, 'boot or fault record')
    require(irq == [1, count, 1, 0, count+1, 0, 0x4c1000, 0x4c0f60, 11932, 0, 0, 0]+last,
            'timer state or saved raw interrupt')
    terminal = registers(cpu_text)
    require(dict(RIP=0x100529, CPL=0, HLT=1, RSP=0x480f20, CS=8, SS=16, R15=saved[0][0],
                 R13=int(admitted)).items() <= terminal.items() and
            'GS =0000 00000000004c1000' in cpu_text and
            terminal['R14'] == (saved[0][1]+(saved[0][15] in (0x40000180, 0x4000018a)) if admitted else 1500000), 'terminal context')
    expected = bytearray(2304)
    if admitted:
        struct.pack_into('<2Q', expected, 0, 0x0a010100, 0x09000200)
        struct.pack_into('<40Q', expected, 512, *saved[0], *saved[1])
        struct.pack_into('<3Q', expected, 832, 16, 2, 0)
        expected[896:896+len(RECORDS)] = RECORDS
        struct.pack_into('<7Q', expected, 896+1288, 0x2010101, *([0x2000101]*5), 0x2000100)
    actual = struct.pack('<288Q', *sum(pages, []))
    require(actual == expected, 'tickets, saved contexts, grant history, block/wake state or slack')
    return dict(irq0=count, scheduled=admitted, switched=16*int(admitted), exit_code=runtime[27],
                last_user_counts=[frame[1] for frame in saved if frame], workspace_sha256=digest(actual))



ITEMS = ('times.json', 'command.json', 'interrupts.log', 'qmp.jsonl', 'qmp-wire.jsonl', 'qemu.log')
CASES = [(board+'-'+kind, board, kernel, task)
         for board in ('pc', 'q35')
         for kind, kernel, task in [('a', 'pair', 'job'), ('b', 'pair', 'job'),
                                    ('reject', 'pair', 'reject'), ('base', 'old', 'reject')]]


def json_bytes(obj):
    return (json.dumps(obj, sort_keys=True, indent=2)+'\n').encode()


def read_capture(folder):
    return {item: (folder/item).read_bytes().decode() for item in ITEMS}


def verify(capture, name, board, kernel, task, disk_hash):
    require(set(capture) == set(ITEMS) and capture['qemu.log'] == '', 'capture inventory')
    cmd = strict_json(capture['command.json'])
    image = Path(cmd[cmd.index('-kernel')+1])
    folder = Path(cmd[-1]).parent
    socket_arg = cmd[cmd.index('-chardev')+1]
    extra = ['-chardev', socket_arg, '-mon', 'chardev=qmp,mode=control',
             '-icount', 'shift=3,align=off,sleep=on', '-d', 'int', '-D', str(folder/'interrupts.log')]
    require(folder.name == name and image == folder.parent/'build'/kernel and
            re.fullmatch(r'socket,id=qmp,fd=[1-9][0-9]*', socket_arg) and
            qemu_args(cmd[0], board, image, folder/'ext2.img')+extra == cmd, 'launch command')
    info = strict_json(capture['times.json'])
    require(info.pop('disk_sha256') == disk_hash and info.pop('image_sha256') == PINS[kernel] and
            info.pop('qemu_sha256') == QEMU, 'launch identities')
    session = bound_journal(capture['qmp.jsonl'].encode(), capture['qmp-wire.jsonl'].encode(), **info)
    tx = session['transactions']

    def command(t):
        req = t['request']
        if req['execute'] == 'human-monitor-command':
            return req['arguments']['command-line']
        return req['execute']

    reads = [f'xp /{n}gx {a:#x}' for a, n in AREAS]
    terminal = ['stop', 'info registers', 'query-status']+reads+['quit']
    require(command(tx[0]) == 'qmp_capabilities' and len(tx) >= 14 and
            list(map(command, tx[-12:])) == terminal and tx[-10]['response']['running'] is False and
            tx[-1]['paused_epoch'] and all(t['paused_epoch'] == tx[-1]['paused_epoch'] for t in tx[-11:]),
            'terminal QMP sequence')
    i = 1
    while i < len(tx)-12:
        require(command(tx[i]) == reads[0] and tx[i]['paused_epoch'] is None, 'poll')
        poll = physical_words(reads[0], tx[i]['response'])
        i += 1
        visible = bool(poll[15]) or poll[2] == 16
        if i == len(tx)-12:
            require(visible, 'terminal transition')
        elif visible:
            require(list(map(command, tx[i:i+3])) == ['stop', 'info registers', 'cont'] and
                    'HLT=1' not in tx[i+1]['response'], 'premature terminal transition')
            i += 3
    require(i == len(tx)-12, 'poll boundary')
    areas = [physical_words(cmd, t['response']) for cmd, t in zip(reads, tx[-9:-1], strict=True)]
    regs, trace, enabled = tx[-11]['response'], capture['interrupts.log'], task == 'job'
    observed = snapshot(areas, regs, trace, enabled)
    rejected = 0
    changes = [(0, 27), (1, 1), (2, 4), (2, 30), (3, 0), (4, 18), (4, 38), (4, 40),
               (4, 49), (4, 55), (7, 17), (7, 23), (7, 31)]
    for page, word in changes:
        modified = [list(row) for row in areas]
        modified[page][word] ^= 1
        try:
            snapshot(modified, regs, trace, enabled)
        except ValueError:
            rejected += 1
    for before, after in [('v=20 ', 'v=21 '), ('R15=0000', 'R15=8000'), ('CR3=000000000041f000', 'CR3=0000000000400000')]:
        try:
            snapshot(areas, regs, trace.replace(before, after, 1), enabled)
        except ValueError:
            rejected += 1
    require(rejected == len(changes)+3, 'altered observation accepted')
    return dict(launch=name, disk_sha256=disk_hash, kernel=kernel, capture_sha256=digest(json_bytes(capture)),
                mutations_rejected=rejected, **observed)


def compressed_snapshot(captures):
    return lzma.compress(json_bytes(captures), preset=3)


def unpack(blob):
    codec = lzma.LZMADecompressor(memlimit=64 << 20)
    plain = codec.decompress(blob, max_length=32 << 20)
    require(codec.eof and not codec.unused_data, 'capture size or trailing bytes')
    return strict_json(plain)


def campaign(args, work, captures):
    output = args.output.resolve()
    captured = {}
    records = []
    disks, bound = build(args.root.resolve(), work, args.compiler.resolve())
    for name, board, image, task in CASES:
        folder = output/name
        raw = disks[task]
        if captures is not None:
            capture = captures[name]
        else:
            if not args.replay:
                info = launch(args.qemu.resolve(), work/image, raw, board, folder)
                info.update(disk_sha256=digest(raw), image_sha256=digest((work/image).read_bytes()),
                            qemu_sha256=QEMU)
                (folder/'times.json').write_bytes(json_bytes(info))
            require((folder/'ext2.img').read_bytes() == raw, 'disk mismatch')
            capture = read_capture(folder)
        records.append(verify(capture, name, board, image, task, digest(raw)))
        captured[name] = capture
        print(name, records[-1]['irq0'], records[-1]['switched'], flush=True)
    if captures is not None:
        require(captured == captures, 'capture set')
    summary = dict(records=records, scheduled_boots=4, controls=4, interrupts=sum(r['irq0'] for r in records),
                   switches=sum(r['switched'] for r in records), timed_wakes=4, forced_grants=4*FORCED,
                   mutations_rejected=sum(r['mutations_rejected'] for r in records),
                   image_sha256=PINS['pair'], parent_sha256=PINS['old'], compiler_sha256=COMPILER,
                   qemu_sha256=QEMU, timer_stack_bound=bound, timer_stack_slack=262144-bound,
                   full_linux_acceptance='HOLD', default_profile_changed=False)
    return json_bytes(summary), captured


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, default=HERE.parent)
    parser.add_argument('--compiler', type=Path, required=True)
    parser.add_argument('--qemu', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--replay', action='store_true')
    parser.add_argument('--pack', type=Path)
    args = parser.parse_args()
    setup(args.root.resolve())
    output = args.output.resolve()
    if args.replay:
        packed = output/'captures.bin.xz'
        records = unpack(packed.read_bytes()) if packed.exists() else None
        with TemporaryDirectory(prefix='disk-pair-') as tmp:
            report, captures = campaign(args, Path(tmp), records)
        require((output/'summary.json').read_bytes() == report, 'summary drift')
        if args.pack:
            args.pack.mkdir(parents=True, exist_ok=False)
            (args.pack/'captures.bin.xz').write_bytes(compressed_snapshot(captures))
            (args.pack/'summary.json').write_bytes(report)
    else:
        require(not args.pack and args.qemu and digest(args.qemu.read_bytes()) == QEMU, 'fresh arguments')
        output.mkdir(parents=True, exist_ok=False)
        work = output/'build'
        work.mkdir()
        report, _ = campaign(args, work, None)
        (output/'summary.json').write_bytes(report)
    print('disk timed pair', 'replay' if args.replay else 'fresh', digest(report))


if __name__ == '__main__':
    main()
