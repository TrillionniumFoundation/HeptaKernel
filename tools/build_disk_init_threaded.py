#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build the opt-in three-thread disk-init kernel and a matching ext2 image."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
SRC = HERE.parent / 'src'
FIXTURES = HERE.parent / 'tests/fixtures'
sys.path.insert(0, str(HERE))
import compose_disk_init_timed_pair as pair
import compose_disk_init_poll_series as series
import compose_disk_init_futex_timer as timed
import compose_disk_init_child_join as join
import compose_disk_init_join_order as order
import compose_disk_init_clone_series as successors
import compose_disk_init_trio_quantum as quantum
import compose_disk_init_group_stop as group
import compose_disk_init_trio_futex as park
import compose_disk_init_trio_timeout as expiry

COMPILER = 'b19fe9a9388a8f1fee38dda4549a7728ec88265d6cc51a571737afeb7e190a78'
SEED = '312746413d6c4163d95e6b2c52ee5331105f630fd1aa60d5b7726f4245ca190d'
ADAPTER_COMPILER = 'c2a074099817e154ef2f708fe5c7bc76623edc7c4028e440f283fbe00e7cd3ab'
IMAGE = '84d2de95592d5a4b5b14ea540a40cf5298d98336d08078d16417872ed782d3ca'
PROGRAMS = {
    'triple': ('thread_trio', dict(rounds=1, retry=0)),
    'rotate': ('thread_trio', dict(rounds=4, retry=0)),
    'samepage': ('thread_trio', dict(rounds=2, retry=1)),
    'once': ('trio_quantum', dict(rounds=3, retry=0)),
    'repeatedquanta': ('trio_quantum', dict(rounds=5, retry=1)),
    'fullslice': ('trio_quantum', dict(rounds=8, retry=0)),
    'leader': ('group_stop', dict(rounds=3, retry=0, at_round=1, actor=1)),
    'secondworker': ('group_stop', dict(rounds=5, retry=0, at_round=2, actor=2)),
    'thirdworker': ('group_stop', dict(rounds=8, retry=0, at_round=6, actor=3)),
    'parktrio': ('trio_futex', dict(rounds=3, retry=0, miss=0)),
    'comparetrio': ('trio_futex', dict(rounds=5, retry=0, miss=1)),
    'wakeagain': ('trio_futex', dict(rounds=8, retry=0, miss=0)),
    'fasttrio': ('trio_timeout', dict(rounds=3, retry=0, nanos=1, passive=0)),
    'naptrio': ('trio_timeout', dict(rounds=3, retry=0, nanos=1, passive=1)),
    'boundarytrio': ('trio_timeout', dict(rounds=5, retry=0, nanos=10000001, passive=1)),
    'maxtrio': ('trio_timeout', dict(rounds=8, retry=0, nanos=60000000, passive=1)),
}


def run(*args, **kwargs):
    return subprocess.run(args, stdout=subprocess.PIPE, check=True, **kwargs).stdout


def digest(raw):
    return sha256(raw).hexdigest()


def pinned(raw, expected, name):
    if digest(raw) != expected:
        raise ValueError('unexpected ' + name)
    return raw


def unit(name):
    return (SRC / ('disk_init_' + name + '_v1.inc.hepta')).read_bytes()


def compose(root):
    base = root / 'src'
    timer = pair.compose((base / 'disk_init_timer_irq.hepta').read_bytes(),
                         (base / 'x86_ready_set_v1.hepta').read_bytes(),
                         (base / 'x86_irq_preempt_user_v1.inc.hepta').read_bytes(),
                         (SRC / 'x86_smp_user_timed_v1.inc.hepta').read_bytes(),
                         (SRC / 'x86_smp_user_blocked_v1.inc.hepta').read_bytes(),
                         unit('timed_pair'))
    # The intermediate call sites are consumed by their respective composers.
    timer = pair.once(timer, b'exports(f0)\n', b'exports(f0,f27)\n')
    timer += unit('yield') + unit('thread_exit')
    timer = pair.once(timer, b'exports(f0,f27)\n', b'exports(f0,f31)\n')
    timer = pair.once(timer, b'{"function":"f20"}', b'{"function":"f32"}')
    timer = series.compose(timer + unit('poll_wait'), unit('poll_series'))
    timer = pair.once(timer, b'exports(f0,f31)\n', b'exports(f0,f40)\n')
    adapter = (SRC / 'disk_init_yield_adapter_v1.hepta').read_bytes()
    start = adapter.index(b'block forward(')
    end = adapter.index(b'  status:u32 = call(', start)
    adapter = pair.once(adapter, adapter[start:end], unit('futex_route'))
    timer, adapter = timed.compose(timer + unit('futex_pair'), adapter)
    timer = pair.once(timer, b'exports(f0,f44)\n', b'exports(f0,f49)\n')
    timer, adapter = join.compose(timer + unit('clone_pair'), adapter)
    timer, adapter = successors.compose(order.compose(timer), adapter)
    timer = pair.once(timer, b'exports(f0,f57)\n', b'exports(f0,f65)\n')
    timer = quantum.compose(timer + unit('thread_trio'))
    return expiry.compose(park.compose(group.compose(timer))), adapter


def layout(source):
    marker = b'        . = ALIGN(4096);\n        __kernel_end'
    areas = (b'        . = ALIGN(256);\n        task_work = .;\n        . += 2304;\n'
             b'        task_end = .;\n        trio_state = .;\n        . += 256;\n        trio_end = .;\n')
    return pair.once(source, marker, areas + marker)


def adapter_compiler(args, work):
    if args.adapter_compiler:
        path = args.adapter_compiler.resolve()
        pinned(path.read_bytes(), ADAPTER_COMPILER, 'adapter compiler')
        return path
    compiler = args.bootcall.resolve()
    pinned(compiler.read_bytes(), SEED, 'bootcall seed')
    run(sys.executable, '-IB', HERE / 'hia_yieldcall_overlay.py', '--output', work,
        '--tools', args.root.resolve() / 'tools', '--hepta', args.hepta.resolve())
    for index, phase in enumerate(('seed', 'self', 'self')):
        data = (work / f'candidate-{phase}.hepta').read_bytes()
        raw = run(compiler, cwd=work, input=data, env={'PATH': ''})
        pinned(raw, ADAPTER_COMPILER, 'adapter self-build')
        compiler = work / f'yieldcall-{index}'
        compiler.write_bytes(raw)
        compiler.chmod(0o700)
    return compiler


def compile_unit(work, name, compiler, data, symbols):
    (work / (name + '.hepta')).write_bytes(data)
    raw = run(compiler, cwd=work, input=data, env={'PATH': ''})
    (work / (name + '.raw.o')).write_bytes(raw)
    options = [part for sym in symbols for part in ('--redefine-sym', sym)]
    run('objcopy', *options, name + '.raw.o', name + '.o', cwd=work)


def make_disk(work, program):
    from disk_init_boot_observe_fixture import disk, init_elf
    suite, values = PROGRAMS[program]
    defs = [part for k, v in values.items() for part in ('--defsym', f'{k}={v}')]
    run('as', '--64', *defs, FIXTURES / f'disk_init_{suite}.S', '-o', 'init.o', cwd=work)
    run('objcopy', '-O', 'binary', '-j', '.text', 'init.o', 'init.bin', cwd=work)
    init = init_elf((work / 'init.bin').read_bytes())
    (work / 'init.elf').write_bytes(init)
    (work / 'ext2.img').write_bytes(disk(init))


def build(args):
    root = args.root.resolve()
    sys.path[:0] = [str(root / 'tools'), str(root / 'tests')]
    import build_disk_init_boot_observe as boot

    compiler = args.compiler.resolve()
    pinned(compiler.read_bytes(), COMPILER, 'kernel compiler')
    work = args.output.resolve()
    work.mkdir(parents=True, exist_ok=False)
    views = adapter_compiler(args, work)
    _, objects, linker = boot.inputs(work)
    if len(objects) != 102 or objects[44].name != '044-named.o':
        raise ValueError('unexpected base object inventory')
    timer, adapter = compose(root)
    compile_unit(work, 'scheduler', compiler, timer,
                 ['f0=native_disk_init_timer_irq', 'f65=native_disk_init_yield'])
    compile_unit(work, 'adapter', views, adapter,
                 ['native_disk_init_usercopy_frame=__real_native_disk_init_usercopy_frame',
                  'native_disk_init_yield_adapter=__wrap_native_disk_init_usercopy_frame'])
    (work / 'trio.ld').write_bytes(layout(linker.read_bytes()))
    (work / 'runtime.S').write_bytes((root / 'arch/x86_64/disk_init_boot.S').read_bytes())
    run('cc', '-m64', '-c', '-nostdlib', '-fno-pie', 'runtime.S', '-o', 'runtime.o', cwd=work)
    # Keep the same first 101 slots as the timed-pair build. Slot 44 is
    # the scheduler, and the syscall adapter follows the fixed object list.
    jobs = list(objects[:101])
    jobs[44] = work / 'scheduler.o'
    run('ld', '-nostdlib', '-z', 'noexecstack', '-z', 'max-page-size=0x1000',
        '-T', 'trio.ld', '--wrap=native_disk_init_usercopy_frame', '-o', 'kernel.elf',
        'runtime.o', *jobs, 'adapter.o', cwd=work)
    run('objcopy', '-O', 'elf32-i386', 'kernel.elf', 'kernel', cwd=work)
    pinned((work / 'kernel').read_bytes(), IMAGE, 'threaded kernel image')
    make_disk(work, args.program)
    outputs = ('scheduler.hepta', 'adapter.hepta', 'scheduler.raw.o', 'adapter.raw.o',
               'scheduler.o', 'adapter.o', 'trio.ld', 'runtime.S', 'runtime.o',
               'kernel.elf', 'kernel', 'init.bin', 'init.elf', 'ext2.img')
    manifest = dict(program=args.program, compiler=COMPILER, adapter_compiler=ADAPTER_COMPILER,
                    base_archive=boot.ARCHIVE_SHA, copied_objects=100,
                    sha256={name: digest((work / name).read_bytes()) for name in outputs})
    (work / 'manifest.json').write_text(json.dumps(manifest, indent=2, sort_keys=True) + '\n')
    return manifest


def arguments():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, default=HERE.parent)
    parser.add_argument('--compiler', type=Path, required=True)
    parser.add_argument('--program', choices=PROGRAMS, required=True)
    parser.add_argument('--output', type=Path, required=True)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument('--bootcall', type=Path)
    source.add_argument('--adapter-compiler', type=Path)
    parser.add_argument('--hepta', type=Path)
    args = parser.parse_args()
    if bool(args.hepta) != bool(args.bootcall):
        parser.error('--hepta and --bootcall must be passed together')
    return args


if __name__ == '__main__':
    result = build(arguments())
    for name in ('kernel', 'ext2.img'):
        print(name, result['sha256'][name])
