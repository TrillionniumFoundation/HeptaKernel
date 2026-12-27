#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise HIA thread identity and single-task exit inside disk-init PID 1."""
import argparse
from pathlib import Path
import re
import struct
import sys
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import test_disk_init_timed_pair as prior
import test_disk_init_yield_jobs as old
from test_disk_init_native_yield import SEED, VIEWS, bootstrap, PINS as PARENT
from test_disk_init_timed_pair import (
    COMPILER, QEMU, FORCED, composer, digest, json_bytes, read_capture, require,
    run, compressed_snapshot, unpack,
)

PINS = {
    'dispatch.hepta': '1c16140f94f246da14f1ff898e6e2d07717e14c65e508aa8b3d0d923fe06fd49',
    'dispatch.raw.o': '90e4b80f2ae5b291306125d91b88bd7e8c33ff5e114d7d571c40a3c06da6e4d1',
    'dispatch.o': '92f72a3ff05ba594fc45e276a2d95f656354d7766b1228c7bfd50f880b1eedd4',
    'route.o': 'b73d55ce57051087fddee6f9f230ae09dbec9277f572bf7292e254fdb48fc8ce',
    'route.raw.o': '2feeeb26162ea37e2579a136853cee399fcbb02218ef009881f49345c62c939e',
    'adapter.hepta': 'aee7bc799b87b9d389285f158717b406d7d16b4a40a4ecb29759cc017888553e',
    'dispatch.elf': '9a90529fb87834a8ad7f8222f9ad24e0412e05d5c9b80ae3a8bc8d783323ca02',
    'dispatch': 'f47350a5aa9d7199d52130589a2560adc8c786e4414a85ad28915d9ef54d51ab',
    'round.bin': '486853c1bb40f814f896f63ed028585e35e90050182771683e99d4a749796425',
    'early.bin': '9c73d74d17b21356e0a52c9b5cf3ec7dfbc9d0b34a59815fba865d02ced8432c',
    'wrong.bin': 'b1b1d8c16bd26cee2a681d46edb92830d9d0fd4111efd32432f14d8aa0832499',
    'single.bin': '0c986087d286edf056e9cdb99ca5aad2b6c9217cae98dc1561598830dca6ce21',
    'badid.bin': '88f89cdb18e5d60c7b709d4ac66477860540fcfea0bb98602b5be58a1f2570d6',
    'badexit.bin': 'eccd77c84adc9e31ffa41ac7dc598d97f3592f5c6832bc3f8ddcaaca9752b2c6',
    'codes.bin': 'f6e96119d09c564654fcbb6ce99a1c9f038996a1270669b3951a77f1e959f49d',
}
JOBS = ['single', 'badid', 'badexit', 'codes']
CASES = [(board+'-'+task, board, 'dispatch', task) for board in ('pc', 'q35') for task in JOBS]
CASES += [(name, board, 'dispatch', task) for name, board, _, task in old.CASES]
BASELINE = old.snapshot


def adapter_controls(work, compiler):
    adapter = (work/'adapter.hepta').read_bytes()
    require(run(compiler, input=adapter, cwd=work, env={'PATH': ''}) ==
            (work/'route.raw.o').read_bytes(), 'repeat adapter compilation')
    sections = [('.process', 0x4145b0), ('.packet', 0x480f60), ('.tasks', 0x4d1700), ('.views', 0x700000)]
    options = ['-Wl,--section-start='+name+'='+hex(base) for name, base in sections]
    run('cc', '-std=c11', '-Wall', '-Wextra', '-Werror', '-O2', '-fno-pie', '-no-pie',
        '-Wl,-z,noexecstack', *options, HERE/'fixtures/disk_init_thread_exit.c',
        'route.raw.o', 'dispatch.o', '-o', 'probe', cwd=work)
    require(run(work/'probe') == b'6 lifetimes, 26 mutated inputs, 2 bounds, 12 stale requests\n',
            'host lifetime check')
    return dict(lifetimes=6, invalid_inputs=26, bounds=2, stale_requests=12)


def candidate(work, compiler, views):
    program = composer.once((work/'timer.hepta').read_bytes(), b'exports(f0)\n', b'exports(f0,f27)\n')
    program += (HERE.parent/'src/disk_init_yield_v1.inc.hepta').read_bytes()
    program += (HERE.parent/'src/disk_init_thread_exit_v1.inc.hepta').read_bytes()
    (work/'dispatch.hepta').write_bytes(program)
    obj = run(compiler, cwd=work, input=program, env={'PATH': ''})
    (work/'dispatch.raw.o').write_bytes(obj)
    run('objcopy', '--redefine-sym', 'f0=native_disk_init_timer_irq',
        '--redefine-sym', 'f27=native_disk_init_yield', 'dispatch.raw.o', 'dispatch.o', cwd=work)
    adapter = (HERE.parent/'src/disk_init_yield_adapter_v1.hepta').read_bytes()
    start = adapter.index(b'block forward(')
    end = adapter.index(b'  status:u32 = call(', start)
    route = (HERE.parent/'src/disk_init_thread_route_v1.inc.hepta').read_bytes()
    adapter = adapter[:start]+route+adapter[end:]
    (work/'adapter.hepta').write_bytes(adapter)
    raw_adapter = run(views, cwd=work, input=adapter, env={'PATH': ''})
    (work/'route.raw.o').write_bytes(raw_adapter)
    run('objcopy', '--redefine-sym', 'native_disk_init_usercopy_frame=__real_native_disk_init_usercopy_frame',
        '--redefine-sym', 'native_disk_init_yield_adapter=__wrap_native_disk_init_usercopy_frame',
        'route.raw.o', 'route.o', cwd=work)
    objects = sorted((work/'native').glob('*.o'))[:101]
    require(len(objects) == 101 and objects[44].name == '044-named.o', 'link input inventory')
    objects[44] = work/'dispatch.o'
    run('ld', '-nostdlib', '-z', 'noexecstack', '-z', 'max-page-size=0x1000', '-T', 'scheduler.ld',
        '--wrap=native_disk_init_usercopy_frame', '-o', 'dispatch.elf', 'runtime.o', *objects,
        'route.o', cwd=work)
    run('objcopy', '-O', 'elf32-i386', 'dispatch.elf', 'dispatch', cwd=work)
    raw = {}
    for early, task in enumerate(['round', 'early', 'wrong']):
        run('as', '--64', '--defsym', f'early={early}', HERE/'fixtures/disk_init_yield_jobs.S',
            '-o', task+'.o', cwd=work)
        run('objcopy', '-O', 'binary', '-j', '.text', task+'.o', task+'.bin', cwd=work)
        raw[task] = disk(init_elf((work/(task+'.bin')).read_bytes()))
    for index, job in enumerate(JOBS):
        run('as', '--64', '--defsym', f'variant={index}', HERE/'fixtures/disk_init_thread_jobs.S',
            '-o', job+'.o', cwd=work)
        run('objcopy', '-O', 'binary', '-j', '.text', job+'.o', job+'.bin', cwd=work)
        raw[job] = disk(init_elf((work/(job+'.bin')).read_bytes()))
    return raw


def build(args, work):
    compiler, views = args.compiler.resolve(), bootstrap(args, work)
    raw, _ = prior.build(args.root.resolve(), work, compiler)
    raw.update(candidate(work, compiler, views))
    for name, expected in PINS.items():
        require(digest((work/name).read_bytes()) == expected, 'native yield build '+name)
    require((work/'dispatch.raw.o').read_bytes() == run(compiler, cwd=work,
            input=(work/'dispatch.hepta').read_bytes(), env={'PATH': ''}), 'repeat compiler')
    syms = {s: int(a, 16) for a, s in re.findall(r'^([0-9a-f]+) . (\w+)$',
            run('nm', work/'dispatch.elf').decode(), re.M)}
    expected = dict(prior.SYMBOLS, native_disk_init_timer_irq=0x243e6d, process_state=0x4145b0,
                    task_work=0x4d1700, task_end=0x4d2000, native_disk_init_yield=0x243ea8,
                    native_syscall_capture=0x22acc8, syscall_stack=0x441000, syscall_top=0x481000,
                    halt_forever=0x100feb, native_disk_init_usercopy_frame=0x319667,
                    __wrap_native_disk_init_usercopy_frame=0x33c4b4)
    require(expected.items() <= syms.items(), 'typed scheduler layout')
    return raw, stack_bounds(work/'dispatch.elf', syms), adapter_controls(work, views)


def stack_bounds(path, syms):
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
    require(len(calls[inner]) == 4 and calls[inner][1:] == [scheduler, bridge, scheduler],
            'preflight, bridge then dispatch')
    irq = 160+depth(syms['native_disk_init_timer_irq'])
    syscall = 224+depth(wrapper)
    prelude = 224+frames[wrapper]+frames[inner]
    require(irq < syms['irq_top']-syms['irq_stack'] and
            syscall < syms['syscall_top']-syms['syscall_stack'], 'stack capacity')
    return dict(irq=irq, syscall=syscall, yield_path=prelude+depth(scheduler),
                bridge_path=prelude+depth(bridge), reachable=len(seen))


def snapshot(areas, cpu_text, trace, task):
    if task not in JOBS:
        return BASELINE(areas, cpu_text, trace, task)
    runtime, faults, irq, *pages = areas[:-2]
    process, request = areas[-2:]
    saved, last = prior.frames(trace, True)
    live = [frame[1]+int(frame[15] in (0x40000180, 0x4000018a)) for frame in saved]
    parity = 0x202 | (4 if not (live[0] & 255).bit_count() % 2 else 0)
    rejected = task in ('badid', 'badexit')
    early = task == 'badid'
    value, status = (0x34, 11) if task == 'codes' else (17, 42)
    expect = list(prior.RUNTIME)
    if rejected:
        count = 6 if early else 7
        expect[2:6] = [12, 22, count, count-1]
        expect[14:16] = [1 if early else 2, 1]
        expect[27:29] = [0, 0]
        terminal = old.syscall_frame(0x102, live[1], 0x40000227 if early else 0x4000026c,
                                     0x246, 186 if early else 60, 0 if early else 17)
        terminal[0] = 0x103
        ready = [0x0a000100, 0x0a010200]
        receipts = [1, 0x0a010100, 0, 0, 0, 0x0a010100, 0 if early else 0x0a010200, 0]
    else:
        expect[4:6] = [10, 9]
        expect[14] = 1
        expect[27:29] = [status, 231]
        terminal = old.syscall_frame(0x101, live[0], 0x400002a4, parity, 231, status)
        ready = [0x0b000180, 0x0a000280]
        receipts = [2, 0x0a010100, 0x0a010200, 0x0b010100, value, 0x0b010100, 0x0a010200, 231]
    require(process == ([0]*4 if rejected else [1, status, 231, 0]) and request == terminal,
            'process and syscall frame')
    require(runtime == expect and faults == [0]*32, 'runtime transition')
    require(irq == [1, 35, 1, 0, 36, 0, 0x4c1000, 0x4c0f60, 11932, 0, 0, 0]+last, 'IRQ snapshot')
    cpu = prior.registers(cpu_text)
    require(dict(CPL=0, HLT=1, CS=8, SS=16, RIP=0x100fed if rejected else 0x100529, RSP=0x480f20,
                 R13=1, R14=terminal[1], R15=terminal[0]).items() <= cpu.items()
            and 'GS =0000 00000000004c1000' in cpu_text, 'CPU terminal state')
    expected = bytearray(2304)
    saved[0] = old.syscall_frame(0x101, live[0], 0x400001e7, 0x246, 0)
    struct.pack_into('<2Q', expected, 0, *ready)
    struct.pack_into('<40Q', expected, 512, *saved[0], *saved[1])
    struct.pack_into('<3Q', expected, 832, 16, 2, 0)
    expected[896:896+len(prior.RECORDS)] = prior.RECORDS
    struct.pack_into('<7Q', expected, 896+1288, 0x2010101, *([0x2000101]*5), 0x2000100)
    struct.pack_into('<8Q', expected, 2240, *receipts)
    actual = struct.pack('<288Q', *sum(pages, []))
    require(actual == expected, 'retirement, survivor and identity receipts')
    return dict(irq0=35, switched=17 if rejected else 18, yields=1, syscall_entries=runtime[4],
                syscall_returns=runtime[5], tag=terminal[0], diagnostic=runtime[3],
                exit_code=None if rejected else status, thread_exit=None if rejected else value,
                identity_returns=(1 if early else 2) if rejected else 3,
                workspace_sha256=digest(actual))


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
        records.append(old.verify(capture, name, board, image, task, digest(raw)))
        captured[name] = capture
        print(name, records[-1]['irq0'], records[-1]['switched'], flush=True)
    if captures is not None:
        require(captured == captures, 'capture set')
    summary = dict(records=records, boots=len(records), interrupts=sum(r['irq0'] for r in records),
                   switches=sum(r['switched'] for r in records), timed_wakes=16, forced_grants=16*FORCED,
                   voluntary=sum(r['yields'] for r in records), rejected_yields=2,
                   group_exits=8, retired_tickets=16, prior_regressions=10,
                   identity_returns=sum(r.get('identity_returns', 0) for r in records),
                   thread_exits=sum(r.get('thread_exit') is not None for r in records),
                   refused_identity=2, refused_thread_exit=2,
                   mutations_rejected=sum(r['mutations_rejected'] for r in records),
                   image_sha256=PINS['dispatch'], parent_sha256=PARENT['dispatch'], compiler_sha256=COMPILER,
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
    global disk, init_elf
    prior.setup(args.root.resolve())
    disk, init_elf = prior.disk, prior.init_elf
    # Reuse the exact prior observer with the extra identity and per-thread expectations.
    old.qemu_args, old.QMP, old.bound_journal = prior.qemu_args, prior.QMP, prior.bound_journal
    old.physical_words, old.strict_json = prior.physical_words, prior.strict_json
    old.PINS = dict(old.PINS, dispatch=PINS['dispatch'])
    old.snapshot = snapshot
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
    print('disk thread exit', 'replay' if args.replay else 'fresh', digest(report))


if __name__ == '__main__':
    main()
