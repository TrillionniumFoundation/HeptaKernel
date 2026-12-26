#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Verify actual task migration between two pairs of fixed x86 CPUs."""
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
from test_x86_smp_cooperative import FIXTURE, SYNC, boot, composition, text_bytes
from test_x86_cooperative_guest import (
    MAX, PRIMITIVE, QEMU, ROUNDS, SAVED, FLAGS, alias, check_binding,
    digest, require, run, selector, token, update,
)

OBSERVER = HERE/'fixtures/x86_smp_handoff/observe.c'
PAIRS = 2
CASES = ('normal', 'stale-sp', 'stale-ticket', 'early', 'stale-publish')
PAIR_WORDS = 16 + ROUNDS*48 + 1040 + 32
WORDS = 4616 + PAIRS*PAIR_WORDS
SIZE = WORDS*8
IMAGES = {
    'normal': '228f63faa04e3b2e75a16ff55619ce9b5090b96f0656fb512a1a892582667ab8',
    'stale-sp': 'efaf90f0d771ddb7a475bdecec4f069b80288dbfec3e5171fc322347970ab75d',
    'stale-ticket': 'a50a47147a3e41f9d6b5510433b70dd66163b770f7abbbe4c0538f9f72d37547',
    'early': 'b75eb0b14c664642dda90b6dff9acdaa24ade511f0ad032abc834c05907771cc',
    'stale-publish': '2a791bd4faf29985c6ad398cb4ef79521f77fb125845a2d384b3d369c6e403a3',
}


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
    gate = run(compiler, input=sources[-1], env={'PATH': ''})
    require(gate == run(compiler, input=sources[-1], env={'PATH': ''}), 'guard compiler drift')
    objects.append(alias(work, 'guard', gate, handoff.OBJECT, ('acquire', 'enter', 'publish')))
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
    require(all(s == {'controller_fence': 16, 'fences.constprop': 32, 'dispatch': 112,
                      'yield_level': 192, 'task_body': 80, 'measured_switch': 64} for s in frames),
            'C observation frames')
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
            for label, count in (('acquire', 4), ('enter', 10), ('publish', 6), ('admit_cpu', 2),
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
                                   stacks=symbols[f'stacks_{pair}'], top=symbols['controllers_low'] + (pair+1)*131072,
                                   frame_bytes=frames[pair]))
        for pair in range(PAIRS):
            require(symbols[f'capture_{pair}'] == 0x400000+(4616+pair*PAIR_WORDS)*8 and
                    symbols[f'stacks_{pair}'] == layout[pair]['stacks'], 'capture or task address drift')
    require(images == IMAGES, 'different paired switch images')
    require(len({item['pc'] for item in layout}) == PAIRS, 'shared switch observer')
    last = layout[-1]['top']
    for item in layout:
        start = item['stacks']
        require(start >= last and start % 4096 == 0, 'task stacks overlap')
        last = start + 8192 + selector.SIZE
    require(last <= 0x600000, 'task stack mapping')
    return images, layout, digest(program)


def pair_model(case, pair, layout):
    """Construct the complete pair page and trace from the ABI and requested scenario."""
    def values(owner, ticket):
        return [0xac31000000000000 ^ (owner << 48) ^ ticket ^ lane for lane in range(1, 7)]

    def frame(owner, ticket):
        registers = values(owner, ticket)
        return [registers[int(i)] for i in layout['lanes']] + [layout['pc']]

    def fence(task, i):
        return 0x7eed19f00d000000 ^ (pair << 48) ^ (task << 12) ^ i

    sizes = layout['frame_bytes']
    switch = sizes['measured_switch']+56
    base = layout['stacks']+4096
    top = base + selector.SIZE
    page = [0]*512
    page[72:76] = [2, base, top, top-64]
    trace = [0]*(ROUNDS*48)
    terminal = [0]*8
    total = high = tested = argument = 0
    marker = 0x123456789abcdef0 ^ 1
    for turn in range(ROUNDS):
        cpu = 2*pair + turn % 2
        off = 48*turn
        ticket = token(1, cpu, turn+2)
        lease = 8*turn+1
        page[0] = lease
        page[8] = ticket
        previous = page[1]
        selected = page[75]
        peak = 72 + 256 + cpu
        page[peak] = max(page[peak], top-selected)
        if turn == 2 and case in ('stale-sp', 'stale-ticket'):
            tested = trace[0] if case == 'stale-ticket' else ticket
            argument = trace[3] if case == 'stale-sp' else selected
            trace[off:off+2] = [ticket, selected]
            trace[off+11:off+13] = [ticket, page[peak]]
            trace[off+40:off+48] = [lease, 0, 0, previous, selected, cpu, 0, tested]
            break

        # A different controller resumes the task's preceding invocation.
        # Its restored task registers carry the previous CPU's ticket.
        end = layout['top'] - (1-turn % 2)*65536
        control = end - sizes['dispatch'] - switch
        local = top - sizes['task_body']
        depth = (turn+1) % 4
        saved = local - (depth+1)*sizes['yield_level'] - switch
        require(base+128 <= saved < local and saved % 16 == control % 16 == 8 and
                end-65536+128 < control < end, 'frame bounds')
        high = max(high, top-saved)
        marker = ((marker ^ ticket)*0x100000001b3 + 0x9e3779b97f4a7c15) & MAX
        total += 1
        page[0] += 1
        old = result = published = 0
        action = 128 if turn+1 == ROUNDS else 3
        early = case == 'early' and turn == 1
        stale = case == 'stale-publish' and turn == 2
        if early:
            tested, argument = ticket, saved
        else:
            page[8] = ((turn+2) << 24) | 256
            if action == 128:
                page[8] |= 128
                published = (turn+1)*8 + 4
                page[0:2] = [published, 0]
                terminal = [0, published, 0, 0, 0, 0, 0, 1]
            else:
                old, result = selected, turn+3
                page[72], page[75] = result, saved
                if stale:
                    tested, argument = ticket, selected
                else:
                    published = (turn+1)*8
                    page[0:2] = [published, saved]
        row = [ticket, selected, control, saved, local, marker, turn+1, old, result,
               action, int(not early), page[8], page[peak], depth]
        row += frame(0, ticket) + frame(1, ticket) + values(0, ticket)
        row += values(1, token(1, cpu ^ 1, turn+1)) if turn else [0]*6
        row += [lease, selected, published, previous, page[75], cpu, high, ticket]
        trace[off:off+48] = row
        if early or stale:
            break

    status = 0x444f4e45 if case == 'normal' else 0x46555345
    record = [CASES.index(case), status, total, 0, tested, argument, 0, total+1] + terminal + trace
    below = [fence(1, i) for i in range(512)]
    record += below + [MAX ^ v for v in below] + [fence(1, i+512) for i in range(16)]
    for cpu in (2*pair, 2*pair+1):
        record += [fence(64+cpu, i) for i in range(16)]
    require(len(record) == PAIR_WORDS, 'pair payload')
    return page, record, total, high


def expected(case, layout):
    words = [0]*4616
    words[136:140] = [1]*4
    words[4608:4612] = [1, 2, 3, 4]
    for pair, worker in enumerate(layout):
        page, record, rounds, high = pair_model(case, pair, worker)
        off = (pair+1)*512
        words[off:off+512] = page
        words += record
    stats = dict(round_trips=PAIRS*rounds, switches=2*PAIRS*rounds,
                 cross_cpu_resumptions=PAIRS*(rounds-1), returned_frames=PAIRS*(2*rounds-1),
                 touched_bytes=high, retirements=PAIRS if case == 'normal' else 0)
    return struct.pack(f'<{WORDS}Q', *words), stats


def verify(raw, model):
    require(raw == model, 'unexpected paired switch observation')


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
             handoff.SOURCE]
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
            model, stats = expected(name, layout)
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
              for metric in ('switches', 'round_trips', 'cross_cpu_resumptions', 'returned_frames', 'retirements')}
    summary = dict(schema='heptakernel.x86-smp-handoff.v1', full_linux_acceptance='HOLD',
                   scope='two migrating tasks on two fixed CPU pairs, IF clear, PC and Q35 MTTCG',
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
