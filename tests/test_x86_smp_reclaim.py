#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise two bounded HIA retirement slots after real cooperative CPU migration."""
import argparse
import json
import lzma
from pathlib import Path
import struct
import sys
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import test_x86_task_handoff as handoff
import test_x86_task_reclaim as reclaim
import test_x86_smp_handoff as migration
from test_x86_smp_cooperative import FIXTURE, SYNC, boot, composition, text_bytes
from test_x86_cooperative_guest import (
    PRIMITIVE, QEMU, ROUNDS, SAVED, FLAGS, alias, check_binding,
    digest, require, run, selector, token, update,
)

OBSERVER = HERE/'fixtures/x86_smp_reclaim/observe.c'
PAIRS = 2
CASES = ('normal', 'missing-sender', 'missing-receiver', 'stale', 'unsafe',
         'wrong-pool', 'active', 'split')
PAIR_WORDS = migration.PAIR_WORDS + 24 + 4096
WORDS = 4616 + PAIRS*PAIR_WORDS
SIZE = WORDS*8
IMAGES = {
    'normal': 'ba319034b8bc35d136bc1c9cf50ceb02d4998ceed766c6ab2d65114d9979358c',
    'missing-sender': '5743a68d0c33f0e2a192799ef7bbb14d1b1f5694b611ae57e0c0f01ff52a4dac',
    'missing-receiver': 'da49a86a1632ef22e7cfb4d6f6bf671e9022baac1ad3641659cf2866b4e7e915',
    'stale': 'e47a444de3fddbc3c595536146e96cec46483bc31241145fc1838bfbcc5174c3',
    'unsafe': '5fcc7afd36137393bc4944d6ca437cb83a812258086294931c466afc245a8d61',
    'wrong-pool': 'eae64b261d9763d7270cca67664dc33f03ff23de758ec64ffb80158490d776a9',
    'active': '4ec228e193b9c0ce4133d3552e5ced41f7d0a2fb6a27364da11c3d9fcb90dc60',
    'split': '4fc5fe5f19da5c73ef961f22038170d14b0b3daf85a10ed386068e4d009d15d5',
}
BEFORE = (
    '755cf39f0a101af478ba6342a080274a4a790b19a43ee51c279a892c40438234',
    '453d33a3a84bd524f111ad3d459dfad8b63a87a36e5131113ad1526f64d2a505',
)


def build(work, compiler, sources):
    switch = alias(work, 'switch', sources[0], PRIMITIVE, ('hia_context_switch',))
    modules = (
        ('ready', selector.READY_OBJECT, ('ready_create', 'ready_wake', 'ready_take', 'ready_finish')),
        ('selector', selector.SELECTOR_OBJECT, ('stack_choose', 'stack_inspect')),
        ('update', update.OBJECT, ('stack_init', 'stack_save')),
    )
    objects = []
    for source, (name, expected, symbols) in zip(sources[1:4], modules, strict=True):
        raw = run(compiler, input=source, env={'PATH': ''})
        require(raw == run(compiler, input=source, env={'PATH': ''}), 'compiler drift ' + name)
        objects.append(alias(work, name, raw, expected, symbols))
    gate = run(compiler, input=sources[-2], env={'PATH': ''})
    require(gate == run(compiler, input=sources[-2], env={'PATH': ''}), 'guard compiler drift')
    objects.append(alias(work, 'guard', gate, handoff.OBJECT, ('acquire', 'enter', 'publish')))
    retire = run(compiler, input=sources[-1], env={'PATH': ''})
    require(retire == run(compiler, input=sources[-1], env={'PATH': ''}), 'reclaimer compiler drift')
    objects.append(alias(work, 'reclaim', retire, reclaim.OBJECT, ('bind_pool', 'acknowledge', 'reclaim')))
    for source, file in zip(sources[4:7], ('start.S', 'start.ld', 'observe.c'), strict=True):
        (work/file).write_bytes(source)
    program = composition(*sources[7:10])
    raw = run(compiler, input=program, env={'PATH': ''})
    require(raw == run(compiler, input=program, env={'PATH': ''}), 'sync compiler drift')
    sync = alias(work, 'sync', raw, SYNC, ('rendezvous', 'admit_cpu'))
    workers, frames = [], []
    for pair in range(PAIRS):
        name = f'worker{pair}'
        run('gcc', *FLAGS, '-fno-stack-protector', '-fno-asynchronous-unwind-tables',
            '-ffreestanding', '-fstack-usage', '-mno-red-zone', '-mgeneral-regs-only', f'-DPAIR={pair}',
            '-c', 'observe.c', '-o', name+'.o', cwd=work)
        workers.append(work/(name+'.o'))
        sizes = {}
        for line in (work/(name+'.su')).read_text().splitlines():
            label, size, kind = line.split('\t')
            require(kind == 'static', 'dynamic observation frame')
            sizes[label.split(':')[-1]] = int(size)
        require(sizes.pop(f'guest_{pair*2}') == 8 and sizes.pop(f'guest_{pair*2+1}') == 8,
                'controller forwarding frames')
        sizes['measured_switch'] = sizes.pop(f'measured_switch_{pair}')
        frames.append(sizes)
    require(all(s == {'controller_fence': 16, 'fences.constprop': 32, 'dispatch': 96,
                      'yield_level': 192, 'task_body': 80, 'measured_switch': 64, 'conclude': 96}
                for s in frames), 'observation frames')
    images = {}
    layout = []
    code = None
    for index, name in enumerate(CASES):
        run('as', '--64', '--defsym', f'variant={index}', 'start.S', '-o', 'start.o', cwd=work)
        exe = work/(name+'.elf')
        run('ld', '-z', 'noexecstack', '-T', 'start.ld', 'start.o', *workers, *objects,
            sync, switch, '-o', exe, cwd=work)
        require(not run('nm', '-u', exe), 'unresolved guest symbols')
        symbols = {line[2]: int(line[0], 16) for line in
                   map(str.split, run('nm', exe).decode().splitlines()) if len(line) == 3}
        require(symbols['capture_bytes'] == SIZE and symbols['arena'] == 0x400000, 'observation layout')
        run('objcopy', '-O', 'elf32-i386', exe, work/name)
        text = text_bytes(exe)
        require(text_bytes(work/name) == text and (code is None or code == text), 'loaded text differs')
        images[name] = digest((work/name).read_bytes())
        if code is None:
            code = text
            calls = run('objdump', '-d', '-M', 'intel', exe).decode()
            for label, count in (('acquire', 6), ('enter', 8), ('publish', 2), ('admit_cpu', 2),
                                 ('bind_pool', 2), ('acknowledge', 4), ('reclaim', 6),
                                 ('measured_switch_0', 2), ('measured_switch_1', 2)):
                require(sum(f'<{label}>' in line and 'call ' in line for line in calls.splitlines())
                        == count, 'direct call count ' + label)
            for pair in range(PAIRS):
                # Temporarily remove one worker's name suffix to reuse the serial
                # instruction checker. Keep executable bytes and symbol addresses fixed.
                view = work/f'view{pair}'
                labels = ('measured_switch', 'switch_input', 'switch_output')
                args = [opt for label in labels for opt in ('--redefine-sym', f'{label}_{pair}={label}')]
                run('objcopy', *args, exe, view)
                require(text_bytes(view) == text, 'observer alias changed instructions')
                offset, lanes = check_binding(switch, view)
                layout.append(dict(pc=symbols[f'measured_switch_{pair}'] + int(offset), lanes=lanes,
                                   stacks=symbols['pool_stacks'] + pair*24576, top=symbols['controllers_low'] + (pair+1)*131072,
                                   frame_bytes=frames[pair]))
        for pair in range(PAIRS):
            require(symbols[f'capture_{pair}'] == 0x400000+(4616+pair*PAIR_WORDS)*8 and
                    symbols['pool_stacks'] + pair*24576 == layout[pair]['stacks'], 'capture or task address drift')
    require(images == IMAGES, 'different stack reclamation images')
    require(len({item['pc'] for item in layout}) == PAIRS, 'shared switch observer')
    last = layout[-1]['top']
    for item in layout:
        start = item['stacks']
        require(start >= last and start % 4096 == 0, 'task stacks overlap')
        last = start + 8192 + selector.SIZE
    require(last <= 0x600000, 'task stack mapping')
    return images, layout, digest(program)


def expected(case, layout, raw):
    require(len(raw) == SIZE, 'capture size')
    words = [0]*4616
    words[136:140] = [1]*4
    words[144:169:8] = [1]*4
    words[4608:4612] = [1, 2, 3, 4]
    gen = ROUNDS+1
    pool = layout[0]['stacks']
    controllers = layout[0]['top']-131072
    returned = 0
    active = case == 'active'
    for pair, worker in enumerate(layout):
        page, trace, total, high = migration.pair_model('normal', pair, worker)
        require(total == ROUNDS and high == 968, 'migration fixture geometry')
        trace[0] = CASES.index(case)
        last = 16 + 48*(ROUNDS-1)
        if active:
            # Keep the owner and final generation intact, before retirement.
            trace[1] = 0x48454c44
            trace[8:16] = [0]*8
            page[0] = (ROUNDS-1)*8+2
            page[1] = trace[last+1]
            page[8] = token(1, 2*pair+1, gen)
            trace[last+10:last+12] = [0, page[8]]
            trace[last+42] = 0
        actor = pair*2 + int(active)
        base = worker['stacks']+4096
        prior = page[72:76]
        sent = not active and case != 'missing-sender' and not (case == 'split' and pair == 1)
        received = not active and case != 'missing-receiver'
        acks = [gen*int(received), gen*int(sent)]
        page[2:6] = [*acks, base, controllers]
        release = case == 'normal' or (case == 'split' and pair == 0)
        result = base if release else 0
        if release:
            returned += 1
            page[6:8] = [gen, base]
            page[72:76] = [0]*4
        sizes = worker['frame_bytes']
        # The linked conclude stores its volatile witness 24 bytes above RSP.
        local = worker['top'] - sizes['dispatch'] - sizes['conclude'] + 24
        witnesses = [local-65536, local]
        candidate = gen-2 if case == 'stale' else gen
        source = pool+4096 if case == 'wrong-pool' else pool
        address = base+256 if case == 'unsafe' else witnesses[actor % 2]
        meta = [base, *witnesses, *acks, 1, 1, actor, candidate, source, address, result,
                page[0], page[8], page[0], page[8], *prior, 1, 0, 0, 0]

        # The old stack includes compiler temporaries. Pin its entire byte
        # sequence and independently check the final inactive frame and guard.
        start = 8*(len(words)+len(trace)+len(meta))
        before = raw[start:start+selector.SIZE]
        require(digest(before) == BEFORE[pair], 'different stack before reclaim')
        contents = list(struct.unpack('<2048Q', before))
        frame = (trace[last+3]-base)//8
        low = 16+48*ROUNDS+1024
        require(contents[frame:frame+7] == trace[last+21:last+28] and
                contents[:16] == trace[low:low+16], 'inactive frame or lower guard')
        after = [0]*2048 if release else contents
        off = (pair+1)*512
        words[off:off+512] = page
        words.extend(trace + meta + contents + after)
    stats = dict(switches=4*ROUNDS, cross_cpu_resumptions=2*(ROUNDS-1),
                 returned_frames=4*ROUNDS-2, retirements=0 if active else PAIRS,
                 reclaimed=returned, retained=PAIRS-returned, scrubbed_bytes=returned*selector.SIZE)
    return struct.pack(f'<{WORDS}Q', *words), stats


def verify(raw, model):
    require(raw == model, 'unexpected reclamation observation')


def controls(raw, model):
    def reject(changed):
        try:
            verify(changed, model)
        except ValueError:
            return
        raise ValueError('modified SMP capture accepted')

    reject(raw[:-1])
    reject(raw+b'\0')
    altered = bytearray(raw)
    for offset in range(0, SIZE, 8):
        altered[offset] ^= 1
        reject(altered)
        altered[offset] ^= 1
    return WORDS+2


def campaign(compiler, switch_object, source_dir, qemu, output, repeats, replay, pack):
    require(1 <= repeats <= 64, 'repeats')
    require(digest(compiler.read_bytes()) == selector.COMPILER, 'kernel compiler')
    require(digest(qemu.read_bytes()) == QEMU, 'QEMU wrapper')
    require(replay or not pack, '--pack requires --replay')
    if not replay:
        output.mkdir(parents=True, exist_ok=False)
    paths = [switch_object, source_dir/'x86_ready_set_v1.hepta', selector.SOURCE, update.SOURCE,
             FIXTURE/'start.S', FIXTURE/'start.ld', OBSERVER, FIXTURE/'rendezvous.inc.hepta',
             source_dir/'x86_smp_workers_v1.inc.hepta', source_dir/'x86_smp_ready_v1.inc.hepta',
             handoff.SOURCE, reclaim.SOURCE]
    sources = [path.read_bytes() for path in paths]
    archive = output/'captures.bin.xz'
    packed = replay and archive.is_file()
    files = {'summary.json'}
    combined = bytearray()
    cases = [(name, board, i) for name in CASES for board in ('pc', 'q35')
             for i in range(repeats if name == 'normal' else 1)]
    if packed:
        require(not archive.is_symlink() and not pack, 'archive path')
        size = len(cases)*SIZE
        decoder = lzma.LZMADecompressor(memlimit=64 << 20)
        data = decoder.decompress(archive.read_bytes(), max_length=size+1)
        require(len(data) == size and decoder.eof and not decoder.unused_data, 'archive size or tail')
        files.add(archive.name)
    observations = []
    negatives = 0
    with TemporaryDirectory() as tmp:
        work = Path(tmp)
        images, layout, program = build(work, compiler, sources)
        for index, (name, board, i) in enumerate(cases):
            path = output/f'{name}-{board}-{i:02}.bin'
            if not replay:
                boot(qemu, work/name, board, path)
            if packed:
                start = index*SIZE
                raw = data[start:start+SIZE]
            else:
                require(not path.is_symlink() and path.is_file(), 'missing capture')
                files.add(path.name)
                raw = path.read_bytes()
            model, stats = expected(name, layout, raw)
            verify(raw, model)
            if pack:
                combined.extend(raw)
            if not i and board == 'pc':
                negatives += controls(raw, model)
            observations.append(dict(case=name, board=board, file=path.name, sha256=digest(raw), **stats))
        require(all(digest((work/name).read_bytes()) == expected_hash
                    for name, expected_hash in images.items()), 'image changed')
    require(sources == [path.read_bytes() for path in paths] and
            digest(compiler.read_bytes()) == selector.COMPILER and digest(qemu.read_bytes()) == QEMU,
            'input drift')
    totals = {metric: sum(item[metric] for item in observations)
              for metric in ('switches', 'cross_cpu_resumptions', 'returned_frames', 'retirements',
                             'reclaimed', 'retained', 'scrubbed_bytes')}
    summary = dict(schema='heptakernel.x86-smp-reclaim.v1', full_linux_acceptance='HOLD',
                   scope='two fixed stack slots, two CPU pairs, IF clear, PC and Q35 MTTCG',
                   before_sha256=BEFORE, reclaim_object_sha256=reclaim.OBJECT,
                   image_sha256=images, switch_object_sha256=PRIMITIVE, compiler_sha256=selector.COMPILER,
                   source_sha256={p.name: digest(raw) for p, raw in zip(paths[1:], sources[1:], strict=True)},
                   qemu_sha256=QEMU, callee_save_order=SAVED, layout=layout,
                   saved_depths=[392, 584, 776, 968], guard_object_sha256=handoff.OBJECT,
                   admission_object_sha256=SYNC, admission_source_sha256=program,
                   capture_bytes=SIZE, modified_captures_refused=negatives,
                   boots=len(cases), observations=observations, **totals)
    encoded = (json.dumps(summary, sort_keys=True, indent=2)+'\n').encode()
    report = output/'summary.json'
    if replay:
        require(not report.is_symlink() and report.read_bytes() == encoded, 'summary drift')
    else:
        report.write_bytes(encoded)
    require({p.name for p in output.iterdir()} == files, 'observation inventory')
    if pack:
        pack.mkdir(parents=True, exist_ok=False)
        (pack/archive.name).write_bytes(lzma.compress(combined))
        (pack/report.name).write_bytes(encoded)
    print(json.dumps(dict(fresh_boots=0 if replay else len(cases), verified=len(cases),
                          full_linux_acceptance='HOLD', **totals), sort_keys=True))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler', type=Path, required=True)
    parser.add_argument('--switch-object', type=Path, required=True)
    parser.add_argument('--source-dir', type=Path, default=selector.READY.parent)
    parser.add_argument('--qemu', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--repeats', type=int, default=3)
    parser.add_argument('--replay', action='store_true')
    parser.add_argument('--pack', type=Path, help='store verified raw bytes in a new directory')
    args = parser.parse_args()
    campaign(args.compiler.resolve(strict=True), args.switch_object, args.source_dir,
             args.qemu.resolve(strict=True), args.output.resolve(), args.repeats, args.replay, args.pack)
