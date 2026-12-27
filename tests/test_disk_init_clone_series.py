#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Create successive child threads, consume their shared TIDs, and retain retired tickets."""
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
import test_disk_init_futex_timer as timed
import test_disk_init_child_join as join
import test_disk_init_join_order as order
import test_disk_init_thread_exit as threads
sys.path.insert(0, str(HERE.parent/'tools'))
from compose_disk_init_clone_series import compose
from test_disk_init_native_yield import SEED, VIEWS
from test_disk_init_timed_pair import (
    COMPILER, QEMU, FORCED, composer, digest, json_bytes, read_capture, require,
    run, compressed_snapshot, unpack,
)

PINS = {
    'many.hepta': 'ea339340341493a975045c8e0f2026cb9fc4072bcf3638b8ca3e51e8cd8fe3e5',
    'many.raw.o': '9288b98cb24aa0a58cef6c4fcb79d13ac22c4316220ae0a3f39a5cf04b88985d',
    'many.o': '5e540010ed8fb8f859328581e5c12904d4c772d5e0d699a7489282233d6f5396',
    'many.elf': 'd4e3e7d855b5d83eec86bb29cb7e50d30441a2f91b88a8fd930db8502cfcdaa8',
    'many': '055b13f6fc591c1b1696e09937c0071969670672bbedb9a47d6f3655b27506de',
    'many-adapter.hepta': '8c2ddb69055331b55e0ab9148e0b91f207f549f5f0e5165b90bea61d409eaf79',
    'many-route.raw.o': '1b3800cd79a03e31c0f4de97d5a56cd20bedf1aeaf1e7284a30532991a0e7e9a',
    'many-route.o': '7bd78e2bc6415e156b22170b9e6ce763162a147e7dadf0680fc6a5ad9fedacb9',
    'nextchild.bin': '4f6ef5a50f38cb5304489b7f235324f43d7d91c729081933bf73416e6b7d8cd0',
    'extended.bin': '4e7d0c61572bb6e73f783fbfba8183fdb95f502018922c89f34c9a2472ea4203',
    'lastslot.bin': '9f0170d36d92bed585245673239f13e90cb92a018d84adbdd62048fafc7e3923',
}
SERIES = dict(nextchild=3, extended=9, lastslot=64)
CASES = [(board+'-'+task, board, 'many', task) for board in ('pc', 'q35') for task in SERIES]
CASES += [(name, board, 'many', task) for name, board, _, task in order.CASES]


def host_object(work, compiler):
    main = (work/'many.hepta').read_bytes()
    data = composer.once(main, b'exports(f0,f57)\n', b'exports(f0,f57,f46)\n')
    raw = run(compiler, input=data, cwd=work, env={'PATH': ''})
    (work/'seenmany.o').write_bytes(raw)
    run('objcopy', '--redefine-sym', 'f57=native_disk_init_yield', 'seenmany.o', 'many-observer.o', cwd=work)
    for name in ('seenmany', 'many.raw'):
        run('objcopy', '-O', 'binary', '-j', '.text', name+'.o', name+'.txtbin', cwd=work)
    require((work/'seenmany.txtbin').read_bytes().startswith((work/'many.raw.txtbin').read_bytes()),
            'extra observation export changed guest code')


def candidate(work, compiler, views):
    program, adapter = compose((work/'order.hepta').read_bytes(),
                               (work/'join-adapter.hepta').read_bytes())
    (work/'many.hepta').write_bytes(program)
    obj = run(compiler, cwd=work, input=program, env={'PATH': ''})
    (work/'many.raw.o').write_bytes(obj)
    run('objcopy', '--redefine-sym', 'f0=native_disk_init_timer_irq',
        '--redefine-sym', 'f57=native_disk_init_yield', 'many.raw.o', 'many.o', cwd=work)
    (work/'many-adapter.hepta').write_bytes(adapter)
    raw_adapter = run(views, cwd=work, input=adapter, env={'PATH': ''})
    (work/'many-route.raw.o').write_bytes(raw_adapter)
    run('objcopy', '--redefine-sym', 'native_disk_init_usercopy_frame=__real_native_disk_init_usercopy_frame',
        '--redefine-sym', 'native_disk_init_yield_adapter=__wrap_native_disk_init_usercopy_frame',
        'many-route.raw.o', 'many-route.o', cwd=work)
    objects = sorted((work/'native').glob('*.o'))[:101]
    require(len(objects) == 101 and objects[44].name == '044-named.o', 'link input inventory')
    objects[44] = work/'many.o'
    run('ld', '-nostdlib', '-z', 'noexecstack', '-z', 'max-page-size=0x1000', '-T', 'scheduler.ld',
        '--wrap=native_disk_init_usercopy_frame', '-o', 'many.elf', 'runtime.o', *objects,
        'many-route.o', cwd=work)
    run('objcopy', '-O', 'elf32-i386', 'many.elf', 'many', cwd=work)
    raw = {}
    for job, limit in SERIES.items():
        run('as', '--64', '--defsym', f'limit={limit}',
            HERE/'fixtures/disk_init_clone_series.S', '-o', job+'.o', cwd=work)
        run('objcopy', '-O', 'binary', '-j', '.text', job+'.o', job+'.bin', cwd=work)
        raw[job] = prior.disk(prior.init_elf((work/(job+'.bin')).read_bytes()))
    return raw



def build(args, work):
    compiler = args.compiler.resolve()
    raw, _, controls = order.build(args, work)
    views = work/'yieldcall-2'
    raw.update(candidate(work, compiler, views))
    for name, expected in PINS.items():
        require(digest((work/name).read_bytes()) == expected, 'many build '+name)
    for name, exe, obj in [('many', compiler, 'many'), ('many-adapter', views, 'many-route')]:
        require((work/(obj+'.raw.o')).read_bytes() == run(exe, cwd=work,
                input=(work/(name+'.hepta')).read_bytes(), env={'PATH': ''}), 'repeat '+name)
    syms = {s: int(a, 16) for a, s in re.findall(r'^([0-9a-f]+) . (\w+)$',
            run('nm', work/'many.elf').decode(), re.M)}
    expected = dict(prior.SYMBOLS, native_disk_init_timer_irq=0x25ca23, process_state=0x4145b0,
                    task_work=0x4d1700, task_end=0x4d2000, native_disk_init_yield=0x25ca5e,
                    native_syscall_capture=0x22acc8, syscall_stack=0x441000, syscall_top=0x481000,
                    halt_forever=0x100feb, native_disk_init_usercopy_frame=0x332217,
                    __wrap_native_disk_init_usercopy_frame=0x35628d)
    require(expected.items() <= syms.items(), 'typed scheduler layout')
    host_object(work, compiler)
    sections = [('.interrupt', 0x4c0f60), ('.clock_state', 0x4c1500),
                ('.process', 0x4145b0), ('.packet', 0x480f60), ('.tasks', 0x4d1700), ('.views', 0x700000)]
    options = ['-Wl,--section-start='+name+'='+hex(base) for name, base in sections]
    run('cc', '-std=c11', '-Wall', '-Wextra', '-Werror', '-O2', '-fno-pie', '-no-pie',
        '-Wl,-Ttext-segment=0x200000', '-Wl,-z,noexecstack', *options,
        HERE/'fixtures/disk_init_clone_series.c', 'many-route.raw.o', 'many-observer.o', '-o', 'probe-many', cwd=work)
    require(run(work/'probe-many') == b'62 successors, 4 exhausted, 248 ticks, 25048 refusals\n',
            'host child series')
    return raw, timed.stack_bounds(work/'many.elf', syms), controls


def history(trace, end):
    marker = 'Servicing hardware INT=0x20\n'
    bodies = trace.split(marker)
    later = list(range(12, end+1, 10))
    require(len(bodies) == 36+len(later) and trace.count('v=') == 35+len(later)
            and trace.count('Servicing hardware INT=') == 35+len(later)
            and 'check_exception' not in trace and 'Triple fault' not in trace, 'timer history')
    pair, last = join.frames(marker.join(bodies[:36]), list(prior.SLOTS))
    saved_a = pair[0]
    live = saved_a[1]+int(saved_a[15] in (0x40000180, 0x4000018a))
    for i, tid in enumerate(later, 35):
        body = bodies[i+1]
        rows = body.splitlines()
        expected = (f'{i:6}: v=20 e=0000 i=0 cpl=3 IP=0043:0000000040000447 pc=0000000040000447 '
                    f'SP=003b:0000000040007ff0 env->regs[R_EAX]={tid:016x}')
        cpu = prior.registers(body)
        last = [0x100+tid, live, 1, tid, 0x246, 0x600000, 0, 0, 0, 0x1250f00, 0x40007ff0,
                0, 0x40000447, 0, tid, 0x40000447, 0x43, 0x246, 0x40007ff0, 0x3b]
        require(len(rows) == 21 and rows[0] == expected and cpu['CPL'] == 3 and cpu['HLT'] == 0
                and 'GS =0000 0000000000000000' in body and
                [cpu[k] for k in prior.REGS] == last, 'successor ID at interrupt')
        last[17] |= 1 << 16
    return 35+len(later), live, last


def snapshot(areas, cpu_text, trace, task):
    runtime, faults, irq, *pages = areas[:-2]
    process, request = areas[-2:]
    end = SERIES[task]
    ticks, live, last = history(trace, end)
    entries = 4*end-2+int(end == 64)
    expect = list(prior.RUNTIME)
    expect[4:6] = [entries, entries-1]
    expect[14] = 1
    expect[28] = 231
    terminal = old.syscall_frame(0x101, live, 0x40000507, 0x246, 231, 42)
    terminal[3] = end+1
    require(process == [1, 42, 231, 0] and request == terminal,
            'surviving parent and its final syscall')
    require(runtime == expect and faults == [0]*32, 'runtime transition')
    require(irq == [1, ticks, 1, 0, ticks+1, 0, 0x4c1000, 0x4c0f60, 11932, 0, 0, 0]+last,
            'IRQ snapshot')
    cpu = prior.registers(cpu_text)
    require(dict(CPL=0, HLT=1, CS=8, SS=16, RIP=0x100529, RSP=0x480f20,
                 R13=1, R14=terminal[1], R15=terminal[0]).items() <= cpu.items()
            and 'GS =0000 00000000004c1000' in cpu_text, 'CPU terminal state')
    expected = bytearray(2304)
    first = old.syscall_frame(0x101, live, 0x400003c7, 0x246, 0, 0x600000)
    first[3] = first[11] = end
    second = old.syscall_frame(0x101, live, 0x40000347, 0x246, 0, 0x1250f00)
    second[3] = end
    second[5] = 0x600000
    second[10] = second[18] = 0x40007ff0
    predecessor = ((end+8) << 24) | 0x10100
    parent = predecessor + (1 << 24)
    child = 0x02010000 | (end << 8)
    struct.pack_into('<6Q', expected, 848, 0x600000, 0, predecessor, child, end, 0)
    struct.pack_into('<8Q', expected, 2240, 2*(end-1), predecessor, child, parent,
                     end, predecessor, child, 231)
    ready = [parent-0x10000+128, 0x0a000280]
    ready.extend(0x02000080 | (tid << 8) for tid in range(3, end+1))
    struct.pack_into(f'<{end}Q', expected, 0, *ready)
    struct.pack_into('<40Q', expected, 512, *first, *second)
    struct.pack_into('<2Q', expected, 832, 16, 2)
    expected[896:896+len(prior.RECORDS)] = prior.RECORDS
    struct.pack_into('<7Q', expected, 896+1288, 0x2010101, *([0x2000101]*5), 0x2000100)
    actual = struct.pack('<288Q', *sum(pages, []))
    require(actual == expected, 'child retirement and parent resumption')
    return dict(irq0=ticks, switched=16+2*(end-1), yields=0,
                syscall_entries=runtime[4], syscall_returns=runtime[5], tag=terminal[0],
                diagnostic=runtime[3], exit_code=42, workspace_sha256=digest(actual),
                waits=end-1, clones=end-1, exhausted=int(end == 64),
                thread_exit=end, thread_retirements=end-1, identity_returns=end-1,
                child_joins=end-1, last_tid=end, resumed_parent=end-1)


def verify(capture, name, board, image, task, disk_hash):
    if task not in SERIES:
        return order.verify(capture, name, board, image, task, disk_hash)
    observed = []

    def save(*args):
        record = snapshot(*args)
        if not observed:
            observed.extend(args)
        return record

    with patch.object(old, 'snapshot', save):
        record = old.verify(capture, name, board, image, task, disk_hash)
    areas, regs, trace, _ = observed
    for page, words in [(3, range(64)), (4, [3, 5, 9, 10, 11, 14, 29, 30, 31, 42, 43, 44, 45, 46, 47]),
                        (7, [24, 25, 26, 27, 28, 29, 30, 31]), (9, [5, 10, 11])]:
        for word in words:
            changed = [list(row) for row in areas]
            changed[page][word] ^= 1
            try:
                snapshot(changed, regs, trace, task)
            except ValueError:
                record['mutations_rejected'] += 1
            else:
                raise ValueError('altered futex evidence accepted')
    for original, altered in [('RCX=0000000040000147', 'RCX=0000000040000146'),
                              ('RSI=0000000040007ff0', 'RSI=0000000040006ff0'),
                              ('RDI=0000000001250f00', 'RDI=0000000000050f00'),
                              ('R10=0000000000600000', 'R10=0000000000600004'),
                              ('RAX=0000000000000000', 'RAX=0000000000000001')]:
        idx = trace.index(original, trace.index('Servicing hardware INT=0x20'))
        try:
            snapshot(areas, regs, trace[:idx]+trace[idx:].replace(original, altered, 1), task)
        except ValueError:
            record['mutations_rejected'] += 1
        else:
            raise ValueError('altered clone register accepted')
    if task == 'lastslot':
        for tid in range(12, 65, 10):
            original = f'R15={tid+0x100:016x}'
            altered = f'R15={tid+0x101:016x}'
            require(trace.count(original) == 1, 'later observation')
            try:
                snapshot(areas, regs, trace.replace(original, altered, 1), task)
            except ValueError:
                record['mutations_rejected'] += 1
            else:
                raise ValueError('altered successor identity accepted')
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
                   switches=sum(r['switched'] for r in records), timed_wakes=84, forced_grants=84*FORCED,
                   voluntary=sum(r['yields'] for r in records), rejected_yields=2,
                   group_exits=66, retired_tickets=120+sum(r.get('last_tid', 0) for r in records),
                   prior_regressions=80, exhausted=sum(r.get('exhausted', 0) for r in records),
                   additional_joins=sum(r.get('resumed_parent', 0) for r in records),
                   host_successors=62, host_ticks=248, host_exhausted=4, host_series_errors=25048,
                   late_compares=sum(r.get('late_compares', 0) for r in records),
                   host_early_exits=64, host_parked_exits=64, host_late_compares=4096,
                   host_order_refusals=10496, host_order_ticks=256,
                   joins=sum(r.get('child_joins', 0) for r in records),
                   host_joins=256, host_join_mismatches=256, host_join_refusals=12385,
                   clones=sum(r.get('clones', 0) for r in records),
                   invalid_clones=sum(r.get('invalid_clone', 0) for r in records),
                   busy_clones=sum(r.get('busy_clone', 0) for r in records),
                   host_clones=64, host_clone_refusals=684,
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
                   thread_exits=sum(r.get('thread_retirements', int(r.get('thread_exit') is not None))
                                    for r in records),
                   refused_identity=2, refused_thread_exit=2,
                   mutations_rejected=sum(r['mutations_rejected'] for r in records),
                   image_sha256=PINS['many'], parent_sha256=order.PINS['order'], compiler_sha256=COMPILER,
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
    old.PINS = dict(old.PINS, many=PINS['many'])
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
    print('disk clone series', 'replay' if args.replay else 'fresh', digest(report))


if __name__ == '__main__':
    main()
