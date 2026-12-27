#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build a typed HIA syscall adapter and replay disk-init scheduling with it."""
import argparse
from pathlib import Path
import re
import subprocess
import sys
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import test_disk_init_timed_pair as prior
import test_disk_init_yield_jobs as old
from test_disk_init_timed_pair import (
    COMPILER, QEMU, FORCED, composer, digest, json_bytes, read_capture, require,
    run, compressed_snapshot, unpack,
)

SEED = '312746413d6c4163d95e6b2c52ee5331105f630fd1aa60d5b7726f4245ca190d'
VIEWS = 'c2a074099817e154ef2f708fe5c7bc76623edc7c4028e440f283fbe00e7cd3ab'
PINS = {
    'dispatch.hepta': '01b4d41ba3e70eb123529e698130dd886a8b890f0f68bd743143de46651e6aa1',
    'dispatch.raw.o': 'f1614a3891e62a2461f914d37b4e118433ddb440f09a7622af12c9f48ef5872e',
    'dispatch.o': 'a3f8c11771fc27edf18aa33606fbf7a0a35d953fc5f3ed33523a4a7c1361e582',
    'route.o': '5eb6809d4ebf48f6dc4e064d9c5468203b1765a94cd93ba01feb04788033ce23',
    'route.raw.o': '8e617473d80a0e85c5441c12ef5e6b41909186be5da052cd69236932e653b0c2',
    'adapter.hepta': 'd64b7b71576cab63e15a5b6e936a555619c62c9d79e2ad931380e995c0bb5be8',
    'dispatch.elf': '796e2f027629e9ffeee7b7e5619b1f7acc5adeb619ca4671f9a5bf8111244a70',
    'dispatch': '1e9cf0f69cd0d2c369fd72738d5a7e979d2591f942c80585a55a457807219224',
    'round.bin': '486853c1bb40f814f896f63ed028585e35e90050182771683e99d4a749796425',
    'early.bin': '9c73d74d17b21356e0a52c9b5cf3ec7dfbc9d0b34a59815fba865d02ced8432c',
    'wrong.bin': 'b1b1d8c16bd26cee2a681d46edb92830d9d0fd4111efd32432f14d8aa0832499',
}
CASES = [(name, board, 'dispatch', task) for name, board, _, task in old.CASES]


def bootstrap(args, work):
    seed = args.bootcall.resolve()
    require(digest(seed.read_bytes()) == SEED, 'bootcall seed')
    run(sys.executable, '-IB', HERE.parent/'tools/hia_yieldcall_overlay.py',
        '--output', work, '--tools', args.root.resolve()/'tools', '--hepta', args.hepta.resolve())
    compiler = seed
    for index, source in enumerate(('seed', 'self', 'self')):
        data = (work/f'candidate-{source}.hepta').read_bytes()
        raw = run(compiler, cwd=work, input=data, env={'PATH': ''})
        require(digest(raw) == VIEWS, 'self-build identity')
        compiler = work/f'yieldcall-{index}'
        compiler.write_bytes(raw)
        compiler.chmod(0o700)
    return compiler


def adapter_controls(work, compiler):
    program = (work/'adapter.hepta').read_bytes()
    require(run(compiler, input=program, cwd=work, env={'PATH': ''}) ==
            (work/'route.raw.o').read_bytes(), 'repeat adapter compilation')
    rejected = 0
    for before, after in [
        (b'native_disk_init_usercopy_frame', b'native_disk_init_usercopy_other'),
        (b'native_disk_init_yield(', b'native_disk_init_idle('),
        (b'(mutbuf,u64,u64)', b'(readbuf,u64,u64)'),
        (b'(mutbuf,u64,u64)', b'(mutbuf,u32,u64)'),
        (b'-> (u32) effects(privilege,read', b'-> (u64) effects(privilege,read'),
        (b'-> (u64) effects(privilege,atomic,read', b'-> (u64) effects(privilege,read'),
        (b'-> (u32) effects(privilege,read', b'-> (u32) effects(privilege,atomic,read'),
    ]:
        require(before in program, 'mutation anchor')
        edited = program.replace(before, after)
        if before.endswith(b'yield('):
            edited = edited.replace(b'"native_disk_init_yield"', b'"native_disk_init_idle"')
        result = subprocess.run([compiler], input=edited, cwd=work, capture_output=True, env={'PATH': ''})
        require(result.returncode > 0 and not result.stdout, 'unexpected import acceptance')
        rejected += 1
    run('cc', '-std=c11', '-Wall', '-Wextra', '-Werror', '-O2', '-no-pie', '-Wl,-z,noexecstack',
        HERE/'fixtures/disk_init_yield_adapter.c', 'route.raw.o', '-o', 'probe', cwd=work)
    require(run(work/'probe') == b'35 forward 12 length refusals\n', 'adapter ABI')
    return dict(fixture_invocations=35, invalid_lengths=12, invalid_imports=rejected)


def candidate(work, compiler, views):
    program = composer.once((work/'timer.hepta').read_bytes(), b'exports(f0)\n', b'exports(f0,f27)\n')
    program += (HERE.parent/'src/disk_init_yield_v1.inc.hepta').read_bytes()
    program += (HERE.parent/'src/disk_init_yield_view_v1.inc.hepta').read_bytes()
    (work/'dispatch.hepta').write_bytes(program)
    obj = run(compiler, cwd=work, input=program, env={'PATH': ''})
    (work/'dispatch.raw.o').write_bytes(obj)
    run('objcopy', '--redefine-sym', 'f0=native_disk_init_timer_irq',
        '--redefine-sym', 'f27=native_disk_init_yield', 'dispatch.raw.o', 'dispatch.o', cwd=work)
    adapter = (HERE.parent/'src/disk_init_yield_adapter_v1.hepta').read_bytes()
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
    expected = dict(prior.SYMBOLS, native_disk_init_timer_irq=0x241924, process_state=0x4145b0,
                    task_work=0x4d1700, task_end=0x4d2000, native_disk_init_yield=0x24195f,
                    native_syscall_capture=0x22acc8, syscall_stack=0x441000, syscall_top=0x481000,
                    halt_forever=0x100feb, native_disk_init_usercopy_frame=0x317117,
                    __wrap_native_disk_init_usercopy_frame=0x339de0)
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
    require(len(calls[inner]) == 3 and calls[inner][1:] == [bridge, scheduler], 'bridge then dispatch')
    irq = 160+depth(syms['native_disk_init_timer_irq'])
    syscall = 224+depth(wrapper)
    prelude = 224+frames[wrapper]+frames[inner]
    require(irq < syms['irq_top']-syms['irq_stack'] and
            syscall < syms['syscall_top']-syms['syscall_stack'], 'stack capacity')
    return dict(irq=irq, syscall=syscall, yield_path=prelude+depth(scheduler),
                bridge_path=prelude+depth(bridge), reachable=len(seen))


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
                   switches=sum(r['switched'] for r in records), timed_wakes=8, forced_grants=8*FORCED,
                   voluntary=sum(r['yields'] for r in records), rejected_yields=2,
                   group_exits=4, retired_tickets=8, prior_regressions=4,
                   mutations_rejected=sum(r['mutations_rejected'] for r in records),
                   image_sha256=PINS['dispatch'], parent_sha256=old.PINS['yield'], compiler_sha256=COMPILER,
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
    # Reuse the exact prior observer with only the additional image identity.
    old.qemu_args, old.QMP, old.bound_journal = prior.qemu_args, prior.QMP, prior.bound_journal
    old.physical_words, old.strict_json = prior.physical_words, prior.strict_json
    old.PINS = dict(old.PINS, dispatch=PINS['dispatch'])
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
    print('disk HIA yield', 'replay' if args.replay else 'fresh', digest(report))


if __name__ == '__main__':
    main()
