#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Combine a private futex wait with active notification or PIT expiry."""
import argparse
from pathlib import Path
import re
import struct
import sys
from tempfile import TemporaryDirectory
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import test_disk_init_timed_pair as prior
import test_disk_init_yield_jobs as old
import test_disk_init_futex_pair as pair
import test_disk_init_thread_exit as threads
sys.path.insert(0, str(HERE.parent/'tools'))
from compose_disk_init_futex_timer import compose
from test_disk_init_native_yield import SEED, VIEWS
from test_disk_init_timed_pair import (
    COMPILER, QEMU, FORCED, composer, digest, json_bytes, read_capture, require,
    run, compressed_snapshot, unpack,
)

PINS = {
    'timed-adapter.hepta': '5e2e4398130735d5e5e7bba65cf4fdd12066fa15db68262b53980dab37ed388c',
    'timed-route.o': '5e0c85e8a9391ecd9e77997518af45b58f4f9b474fb3014b109b04b341ac5dcc',
    'timed-route.raw.o': '4681f981212f67a8bc259cf4ad213b0864215952f049a808ada573c023ea9752',
    'timed.hepta': '9a99b09f12aed32d87f65c7cea35b75385852e8099908b97a235d2de69205a20',
    'timed.raw.o': '82290c01c92a817a16785a2ec8400e2b968b1f7b73a491ef8d7b36228d39238b',
    'timed.o': '89067ace0d30ed780111910f321f4b3724e54c2094a52daca423ac9b5ddf0cb4',
    'timed.elf': '16a8d9e99b34d4c4adc2b25528820cd3155e1a5a71a2462a4a2b78a0902c39ba',
    'timed': 'd55fd4fad123c0251e941ffad0931c938b39979315fe5004421b88cdd3bc3f44',
    'fast.bin': 'ccb3e1d7cb91fac1e860682d12cf4282b60d7c7c13ca8cfb197b99c0397ccd7d',
    'delayed.bin': 'fdba035632d2c1e8f1840d48fbf411c8478bc6472e3f6f553615980617965dc0',
    'shortest.bin': '4b1a9d202e4c4dc47a119b17015c01f38000fa38187fc91ad65cf075c5e3d89a',
    'boundary.bin': 'edc2d1d77352d6be0c9df507426c360bd61820dd9dd923728be3bd43e307b6d7',
    'cap.bin': 'd8268be75533691c0baf39f752bf30cca97535dd233f3c1352a7977a06172d43',
    'over.bin': 'a0d0778b1f384364c812f71c5494dcd588a7932106d4235db0e09ef3948f8d67',
}
DURATIONS = dict(fast=(1, 0), delayed=(60000000, 0), shortest=(1, 1),
                 boundary=(10000001, 1), cap=(60000000, 1), over=(60000001, 0))
CASES = [(board+'-'+task, board, 'timed', task) for board in ('pc', 'q35') for task in DURATIONS]
CASES += [(name, board, 'timed', task) for name, board, _, task in pair.CASES]


def host_object(work, compiler):
    main = (work/'timed.hepta').read_bytes()
    data = composer.once(main, b'exports(f0,f44)\n', b'exports(f0,f44,f46)\n')
    raw = run(compiler, input=data, cwd=work, env={'PATH': ''})
    (work/'observed.o').write_bytes(raw)
    run('objcopy', '--redefine-sym', 'f44=native_disk_init_yield', 'observed.o', 'observer.o', cwd=work)
    for name in ('observed', 'timed.raw'):
        run('objcopy', '-O', 'binary', '-j', '.text', name+'.o', name+'.txtbin', cwd=work)
    require((work/'observed.txtbin').read_bytes().startswith((work/'timed.raw.txtbin').read_bytes()),
            'extra observation export changed guest code')


def candidate(work, compiler, views):
    program, adapter = compose((work/'futex.hepta').read_bytes(),
                               (work/'futex-adapter.hepta').read_bytes())
    (work/'timed.hepta').write_bytes(program)
    obj = run(compiler, cwd=work, input=program, env={'PATH': ''})
    (work/'timed.raw.o').write_bytes(obj)
    run('objcopy', '--redefine-sym', 'f0=native_disk_init_timer_irq',
        '--redefine-sym', 'f44=native_disk_init_yield', 'timed.raw.o', 'timed.o', cwd=work)
    (work/'timed-adapter.hepta').write_bytes(adapter)
    raw_adapter = run(views, cwd=work, input=adapter, env={'PATH': ''})
    (work/'timed-route.raw.o').write_bytes(raw_adapter)
    run('objcopy', '--redefine-sym', 'native_disk_init_usercopy_frame=__real_native_disk_init_usercopy_frame',
        '--redefine-sym', 'native_disk_init_yield_adapter=__wrap_native_disk_init_usercopy_frame',
        'timed-route.raw.o', 'timed-route.o', cwd=work)
    objects = sorted((work/'native').glob('*.o'))[:101]
    require(len(objects) == 101 and objects[44].name == '044-named.o', 'link input inventory')
    objects[44] = work/'timed.o'
    run('ld', '-nostdlib', '-z', 'noexecstack', '-z', 'max-page-size=0x1000', '-T', 'scheduler.ld',
        '--wrap=native_disk_init_usercopy_frame', '-o', 'timed.elf', 'runtime.o', *objects,
        'timed-route.o', cwd=work)
    run('objcopy', '-O', 'elf32-i386', 'timed.elf', 'timed', cwd=work)
    raw = {}
    for job, (ns, passive) in DURATIONS.items():
        run('as', '--64', '--defsym', f'nanos={ns}', '--defsym', f'passive={passive}',
            HERE/'fixtures/disk_init_futex_timer.S', '-o', job+'.o', cwd=work)
        run('objcopy', '-O', 'binary', '-j', '.text', job+'.o', job+'.bin', cwd=work)
        raw[job] = prior.disk(prior.init_elf((work/(job+'.bin')).read_bytes()))
    return raw


def stack_bounds(path, syms, *, reads=4):
    # Sum every 4 KiB probe step as well as the residual frame subtraction.
    # The existing bridge and the scheduler execute as siblings in the adapter.
    body = run('objdump', '-d', '-M', 'intel', '--no-show-raw-insn', path).decode()
    frames, calls, odd = {}, {}, {}
    fn = None
    for m in re.finditer(r'^ *([0-9a-f]+):\s+([^\n]+)', body, re.M):
        pc, op = int(m[1], 16), ' '.join(m[2].split())
        if op == 'push rbp':
            fn = pc
            frames[fn], calls[fn], odd[fn] = 16, [], []
        elif fn is None:
            continue
        elif op.startswith('sub rsp,0x'):
            frames[fn] += int(op.split(',')[1], 16)
        elif re.match(r'call [0-9a-f]+ ', op):
            calls[fn].append(int(op.split()[1], 16))
        elif op.startswith(('push', 'pop', 'call ')) or re.match(r'\w+ (?:e|r)sp,', op):
            odd[fn].append((pc, op))

    seen = set()

    def depth(fn, parents=()):
        require(fn in frames and fn not in parents, f'unknown or cyclic call {fn:x}')
        extra = odd[fn]
        if extra:
            pc = extra[0][0]
            require(extra == [(pc, 'pushf'), (pc+1, 'pop rax')], f'unexpected stack operation {fn:x}')
        seen.add(fn)
        return frames[fn]+max([8]+[depth(child, parents+(fn,)) for child in calls[fn]])

    wrapper = syms['__wrap_native_disk_init_usercopy_frame']
    bridge = syms['native_disk_init_usercopy_frame']
    scheduler = syms['native_disk_init_yield']
    require(re.search(r'<bridge_call_site>:\n +[0-9a-f]+:\s+call\s+'
                      + f'{wrapper:x} <__wrap_native_disk_init_usercopy_frame>', body), 'adapter call')
    require(len(calls[wrapper]) == 1, 'single adapter entry')
    inner = calls[wrapper][0]
    require(reads in (4, 7, 9) and len(calls[inner]) == reads+4 and calls[inner][1+reads:] == [scheduler, bridge, scheduler]
            and len(set(calls[inner][1:1+reads])) == 1 and calls[inner][1] != calls[inner][0],
            'read number, bounded reads, preflight, bridge then dispatch')
    irq = 160+depth(syms['native_disk_init_timer_irq'])
    syscall = 224+depth(wrapper)
    prelude = 224+frames[wrapper]+frames[inner]
    require(irq < syms['irq_top']-syms['irq_stack'] and
            syscall < syms['syscall_top']-syms['syscall_stack'], 'stack capacity')
    return dict(irq=irq, syscall=syscall, yield_path=prelude+depth(scheduler),
                bridge_path=prelude+depth(bridge), reachable=len(seen))


def build(args, work):
    compiler = args.compiler.resolve()
    raw, _, controls = pair.build(args, work)
    views = work/'yieldcall-2'
    raw.update(candidate(work, compiler, views))
    for name, expected in PINS.items():
        require(digest((work/name).read_bytes()) == expected, 'timed build '+name)
    for name, exe, obj in [('timed', compiler, 'timed'), ('timed-adapter', views, 'timed-route')]:
        require((work/(obj+'.raw.o')).read_bytes() == run(exe, cwd=work,
                input=(work/(name+'.hepta')).read_bytes(), env={'PATH': ''}), 'repeat '+name)
    syms = {s: int(a, 16) for a, s in re.findall(r'^([0-9a-f]+) . (\w+)$',
            run('nm', work/'timed.elf').decode(), re.M)}
    expected = dict(prior.SYMBOLS, native_disk_init_timer_irq=0x24e576, process_state=0x4145b0,
                    task_work=0x4d1700, task_end=0x4d2000, native_disk_init_yield=0x24e5b1,
                    native_syscall_capture=0x22acc8, syscall_stack=0x441000, syscall_top=0x481000,
                    halt_forever=0x100feb, native_disk_init_usercopy_frame=0x323d67,
                    __wrap_native_disk_init_usercopy_frame=0x3479a3)
    require(expected.items() <= syms.items(), 'typed scheduler layout')
    host_object(work, compiler)
    sections = [('.process', 0x4145b0), ('.interrupt', 0x4c0f60), ('.packet', 0x480f60), ('.clock_state', 0x4c1500),
                ('.tasks', 0x4d1700), ('.views', 0x700000)]
    options = ['-Wl,--section-start='+name+'='+hex(base) for name, base in sections]
    run('cc', '-std=c11', '-Wall', '-Wextra', '-Werror', '-O2', '-fno-pie', '-no-pie',
        '-Wl,-Ttext-segment=0x200000', '-Wl,-z,noexecstack', *options,
        HERE/'fixtures/disk_init_futex_timer.c', 'timed-route.raw.o', 'observer.o', '-o', 'probe-timed', cwd=work)
    require(run(work/'probe-timed') == b'81 active winners, 19 timeouts, 2732 timed refusals\n',
            'host word checks')
    return raw, stack_bounds(work/'timed.elf', syms), controls


def snapshot(areas, cpu_text, trace, task, *, clock_ticks=None):
    runtime, faults, irq, *pages = areas[:-2]
    process, request = areas[-2:]
    ns, passive = DURATIONS[task]
    refused = ns > 60000000
    active = not passive and not refused
    extra = 1+(ns+9999999)//10000000 if passive else 0
    if clock_ticks is not None:
        require(type(clock_ticks) is int and (1 <= clock_ticks <= 64 if passive else clock_ticks == 0),
                'monotonic delivery window')
        extra = clock_ticks
    ticks = 35+extra
    with patch.object(prior, 'SLOTS', list(prior.SLOTS)+[1]*extra):
        saved, last = prior.frames(trace, True)
    live = [frame[1]+int(frame[15] in (0x40000180, 0x4000018a)) for frame in saved]
    entries = 3 if refused else 4 if passive else 8
    expect = list(prior.RUNTIME)
    expect[4:6] = [entries, entries-1]
    if refused:
        expect[2:4] = [12, 22]
        expect[14:16] = [1, 1]
        expect[27:29] = [0, 0]
        terminal = old.syscall_frame(0x101, live[0], 0x400001e7, 0x246, 202, 0x600000)
        ready = [0x0a010100, 0x09000200]
    else:
        expect[14] = 0
        expect[28] = 231
        terminal = old.syscall_frame(0x101, live[0], 0x4000020c, 0x246, 231, 42)
        ready = [0x0b000180, 0x0b000280]
    terminal[5] = 0x600008
    terminal[10:12] = [128, 0x81234567]
    require(process == ([0]*4 if refused else [1, 42, 231, 0]) and request == terminal,
            'process and timed futex return')
    require(runtime == expect and faults == [0]*32, 'runtime transition')
    require(irq == [1, ticks, 1, 0, ticks+1, 0, 0x4c1000, 0x4c0f60, 11932, 0, 0, 0]+last,
            'IRQ snapshot')
    cpu = prior.registers(cpu_text)
    require(dict(CPL=0, HLT=1, CS=8, SS=16, RIP=0x100fed if refused else 0x100529, RSP=0x480f20,
                 R13=1, R14=terminal[1], R15=terminal[0]).items() <= cpu.items()
            and 'GS =0000 00000000004c1000' in cpu_text, 'CPU terminal state')
    expected = bytearray(2304)
    if not refused:
        saved[0] = old.syscall_frame(0x101, live[0], 0x400001e7, 0x246, 0, 0x600000)
        saved[0][5] = 0x600008
        saved[0][10:12] = [128, 0x81234567]
        winner = (1 << 64)-110 if passive else 0x0a010200
        struct.pack_into('<6Q', expected, 848, 0x600000, 35, 0x0a010100, winner, 0x81234567, ticks)
        struct.pack_into('<8Q', expected, 2240, 2, 0x0a010100, 0x0a010200, 0x0b010100, 0x0b010200, 0, ns, 231)
    if active:
        saved[1] = old.syscall_frame(0x102, live[1], 0x400001e7, 0x246, 0, 0x600000)
        saved[1][10:12] = [129, 1]
    struct.pack_into('<2Q', expected, 0, *ready)
    struct.pack_into('<40Q', expected, 512, *saved[0], *saved[1])
    struct.pack_into('<2Q', expected, 832, 16, 2)
    expected[896:896+len(prior.RECORDS)] = prior.RECORDS
    struct.pack_into('<7Q', expected, 896+1288, 0x2010101, *([0x2000101]*5), 0x2000100)
    actual = struct.pack('<288Q', *sum(pages, []))
    require(actual == expected, 'timed futex slot and receipt')
    return dict(irq0=ticks, switched=16 if refused else 18, yields=int(active),
                syscall_entries=runtime[4], syscall_returns=runtime[5], tag=terminal[0],
                diagnostic=runtime[3], exit_code=None if refused else 42, workspace_sha256=digest(actual),
                waits=int(not refused), wake_returns=int(active), no_waiter=int(active),
                timeout_winner=int(passive), requested_ns=ns, rejected_time=int(refused),
                waiting_ticks=extra)


def verify(capture, name, board, image, task, disk_hash):
    if task not in DURATIONS:
        return pair.verify(capture, name, board, image, task, disk_hash)
    observed = []

    def save(*args):
        record = snapshot(*args)
        if not observed:
            observed.extend(args)
        return record

    with patch.object(old, 'snapshot', save):
        record = old.verify(capture, name, board, image, task, disk_hash)
    areas, regs, trace, _ = observed
    for page, words in [(4, [5, 9, 10, 11, 14, 29, 30, 31, 42, 43, 44, 45, 46, 47]),
                        (7, [24, 25, 26, 30, 31]), (9, [5, 10, 11])]:
        for word in words:
            changed = [list(row) for row in areas]
            changed[page][word] ^= 1
            try:
                snapshot(changed, regs, trace, task)
            except ValueError:
                record['mutations_rejected'] += 1
            else:
                raise ValueError('altered futex evidence accepted')
    return record


def campaign(args, work, captures):
    output = args.output.resolve()
    captured = {}
    records = []
    disks, bound, controls = build(args, work)
    for name, board, image, task in CASES:
        folder = output/name
        raw = disks[task]
        if captures is not None:
            capture = captures[name]
        else:
            if not args.replay:
                info = old.launch(args.qemu.resolve(), work/image, raw, board, folder)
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
    summary = dict(records=records, boots=len(records), interrupts=sum(r['irq0'] for r in records),
                   switches=sum(r['switched'] for r in records), timed_wakes=56, forced_grants=56*FORCED,
                   voluntary=sum(r['yields'] for r in records), rejected_yields=2,
                   group_exits=38, retired_tickets=76, prior_regressions=46,
                   futex_expired=sum(r.get('timeout_winner', 0) for r in records),
                   futex_time_refused=sum(r.get('rejected_time', 0) for r in records),
                   host_timed_active=81, host_timed_expired=19, host_timed_rejected=2732,
                   futex_parks=sum(r.get('waits', 0) for r in records),
                   futex_wakes=sum(r.get('wake_returns', 0) for r in records),
                   futex_eagain=sum(r.get('eagain', 0) for r in records),
                   futex_empty=sum(r.get('no_waiter', 0) for r in records),
                   futex_refusals=sum(r.get('refused_worker', 0) for r in records),
                   host_futex_pairs=34, host_futex_refusals=2142,
                   series_waits=sum(r.get('series_waits', 0) for r in records), rejected_series=2,
                   timeouts=sum(r.get('series_waits', int(r.get('waiting_ticks', 0) > 0)) for r in records),
                   host_series_waits=560, host_series_refusals=9685,
                   wait_interrupts=sum(r.get('waiting_ticks', 0) for r in records),
                   rejected_poll=4, immediate_poll=2, timer_checks=62, timer_refusals=29,
                   identity_returns=sum(r.get('identity_returns', 0) for r in records),
                   thread_exits=sum(r.get('thread_exit') is not None for r in records),
                   refused_identity=2, refused_thread_exit=2,
                   mutations_rejected=sum(r['mutations_rejected'] for r in records),
                   image_sha256=PINS['timed'], parent_sha256=pair.PINS['futex'], compiler_sha256=COMPILER,
                   seed_sha256=SEED, adapter_compiler_sha256=VIEWS, adapter_controls=controls,
                   qemu_sha256=QEMU, stack_bound=bound,
                   full_linux_acceptance='HOLD', default_profile_changed=False)
    return json_bytes(summary), captured


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, default=HERE.parent)
    parser.add_argument('--compiler', type=Path, required=True)
    parser.add_argument('--bootcall', type=Path, required=True)
    parser.add_argument('--hepta', type=Path, required=True)
    parser.add_argument('--qemu', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--replay', action='store_true')
    parser.add_argument('--pack', type=Path)
    args = parser.parse_args()
    prior.setup(args.root.resolve())
    threads.disk, threads.init_elf = prior.disk, prior.init_elf
    # Preserve the previous QMP and IRQ observers for every older disk.
    old.qemu_args, old.QMP, old.bound_journal = prior.qemu_args, prior.QMP, prior.bound_journal
    old.physical_words, old.strict_json = prior.physical_words, prior.strict_json
    old.PINS = dict(old.PINS, timed=PINS['timed'])
    output = args.output.resolve()
    if args.replay:
        packed = output/'captures.bin.xz'
        records = unpack(packed.read_bytes()) if packed.exists() else None
        with TemporaryDirectory(prefix='disk-yield-') as tmp:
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
    print('disk futex timer', 'replay' if args.replay else 'fresh', digest(report))


if __name__ == '__main__':
    main()
