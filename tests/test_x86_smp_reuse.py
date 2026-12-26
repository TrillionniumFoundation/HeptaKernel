#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reuse one released stack per pair and verify actual task-2 execution."""
import argparse
import json
import lzma
from pathlib import Path
import struct
import sys
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import test_x86_task_reuse as reuse
import test_x86_smp_reclaim as retirement
import test_x86_task_handoff as handoff
import test_x86_task_reclaim as reclaim
import test_x86_smp_handoff as migration
from test_x86_smp_cooperative import FIXTURE, SYNC, boot, composition, text_bytes
from test_x86_cooperative_guest import (
    PRIMITIVE, QEMU, ROUNDS, SAVED, FLAGS, alias, check_binding,
    digest, require, run, selector, token, update,
)

OBSERVER = HERE/'fixtures/x86_smp_reuse/observe.c'
PAIRS = 2
INPUTS = {
    'normal': ('normal', 0), 'missing': ('missing-sender', 0), 'active': ('active', 0),
    'split': ('split', 0), 'stale-ticket': ('normal', 1), 'exhausted': ('normal', 2),
    'stale-generation': ('normal', 3), 'wrong-cpu': ('normal', 4),
}
CASES = tuple(INPUTS)
PAIR_WORDS = retirement.PAIR_WORDS
WORDS = retirement.WORDS + 4096
SIZE = WORDS*8
IMAGES = {
    'normal': 'be304e6c6eeb403fe84a6bae2accbe604e26c755265abf4a9ac274e1037a6e92',
    'missing': '3a1ffd04f6d76aa92d6a79213a3b92d235be69efd4ff802786065fd628a3ba14',
    'active': '0748aa8bced1b91a4b1943c0a2e04890f5e7298c7885bbd98093d2d489783434',
    'split': 'ebf20bcf8768fba366edd83a03f44f396b1e273a7bf88ad7fecee4f33ad92962',
    'stale-ticket': '636fd8c34b6cc432359ec49af9ea0f2efed4cd32152f8ff061c9f7ad6c73b51e',
    'exhausted': 'c4e4acc512117c6ffac4f40f92abe21debef503c0b2d68f31b46d2887d6434a7',
    'stale-generation': '959168ac8db5e1a2bda2546dc318f2f40929f909781c8a935cd3be2e6ed905b7',
    'wrong-cpu': 'c818ec0d9f33d3970dd4cf8b9a0df7144320529e6763d08d5a9621795ce803d8',
}
BEFORE = (
    '53ce81ebd8d9093485c1a154c3fff66332cb5d2a73a0714d13463284ceef7474',
    '928633a26b20b1a58b40d44ae4be4fe5cdc080659c2021779a60fba9f980f171',
)
AFTER_RUN = (
    '145ae260e9070080d0cdfcd8064a61c44fc86a9d556a41ce9f8b0d2d2af560a6',
    'd5afc860989a08bb799c0e121d73f494920db2c6efc6f096f32c428266cadf86',
)
INITIAL_FIXTURE = '88e65a4cad730bdd6914c07216224e46841727c734b4e12f1bee0020755944a2'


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
    gate = run(compiler, input=sources[10], env={'PATH': ''})
    require(gate == run(compiler, input=sources[10], env={'PATH': ''}), 'guard compiler drift')
    objects.append(alias(work, 'guard', gate, handoff.OBJECT, ('acquire', 'enter', 'publish')))
    retire = run(compiler, input=sources[11], env={'PATH': ''})
    require(retire == run(compiler, input=sources[11], env={'PATH': ''}), 'reclaimer compiler drift')
    objects.append(alias(work, 'reclaim', retire, reclaim.OBJECT, ('bind_pool', 'acknowledge', 'reclaim')))
    require(digest(sources[6]) == INITIAL_FIXTURE, 'prior observer changed')
    extension = reuse.source(sources[12], sources[11])
    fresh = run(compiler, input=extension, env={'PATH': ''})
    require(fresh == run(compiler, input=extension, env={'PATH': ''}), 'reuse compiler drift')
    objects.append(alias(work, 'reuse', fresh, reuse.OBJECT, ('reserve_slot', 'activate_slot')))
    (work/'start.S').write_bytes(sources[4])
    (work/'start.ld').write_bytes(sources[5])
    for path, raw in ((retirement.OBSERVER, sources[6]), (OBSERVER, sources[13])):
        folder = work/path.parent.name
        folder.mkdir()
        (folder/path.name).write_bytes(raw)
    driver = 'x86_smp_reuse/observe.c'
    program = composition(*sources[7:10])
    raw = run(compiler, input=program, env={'PATH': ''})
    require(raw == run(compiler, input=program, env={'PATH': ''}), 'sync compiler drift')
    sync = alias(work, 'sync', raw, SYNC, ('rendezvous', 'admit_cpu'))
    workers, frames = [], []
    for pair in range(PAIRS):
        name = f'worker{pair}'
        run('gcc', *FLAGS, '-fno-stack-protector', '-fno-asynchronous-unwind-tables',
            '-ffreestanding', '-fstack-usage', '-mno-red-zone', '-mgeneral-regs-only', f'-DPAIR={pair}',
            '-fno-strict-aliasing', '-c', driver, '-o', name+'.o', cwd=work)
        workers.append(work/(name+'.o'))
        sizes = {}
        for line in (work/(name+'.su')).read_text().splitlines():
            label, size, kind = line.split('\t')
            require(kind == 'static', 'dynamic observation frame')
            sizes[label.split(':')[-1]] = int(size)
        require(sizes.pop(f'guest_{pair*2}') == 8 and sizes.pop(f'guest_{pair*2+1}') == 8,
                'controller forwarding frames')
        sizes['measured_switch'] = sizes.pop(f'measured_switch_{pair}')
        require(sizes.pop(f'initial_{pair*2}') == 8 and sizes.pop(f'initial_{pair*2+1}') == 8,
                'initial wrappers')
        sizes['fresh_body'] = sizes.pop(f'fresh_body_{pair}')
        frames.append(sizes)
    require(all(s == {'controller_fence': 16, 'fences.constprop': 32, 'dispatch': 96,
                      'yield_level': 192, 'task_body': 80, 'measured_switch': 64, 'conclude': 96,
                      'fresh_body': 128, 'run_new': 96, 'sequence': 80} for s in frames),
            'observer stack frames')
    images = {}
    layout = []
    code = None
    for name in CASES:
        initial, probe = INPUTS[name]
        variant = retirement.CASES.index(initial)
        run('gcc', *FLAGS, '-ffreestanding', f'-DPROBE={probe}', '-c', driver, '-o', 'probe.o', cwd=work)
        run('as', '--64', '--defsym', f'variant={variant}', 'start.S', '-o', 'start.o', cwd=work)
        exe = work/(name+'.elf')
        run('ld', '-z', 'noexecstack', '-T', 'start.ld', 'start.o', *workers, 'probe.o', *objects,
            sync, switch, '-o', exe, cwd=work)
        require(not run('nm', '-u', exe), 'unresolved guest symbols')
        symbols = {line[2]: int(line[0], 16) for line in
                   map(str.split, run('nm', exe).decode().splitlines()) if len(line) == 3}
        require(symbols['capture_bytes'] == SIZE and symbols['arena'] == 0x400000 and
                symbols['snapshots'] == 0x400000+retirement.SIZE, 'observation layout')
        run('objcopy', '-O', 'elf32-i386', exe, work/name)
        text = text_bytes(exe)
        require(text_bytes(work/name) == text and (code is None or code == text), 'loaded text differs')
        images[name] = digest((work/name).read_bytes())
        if code is None:
            code = text
            calls = run('objdump', '-d', '-M', 'intel', exe).decode()
            for label, count in (('acquire', 6), ('enter', 8), ('publish', 2), ('admit_cpu', 2),
                                 ('bind_pool', 2), ('acknowledge', 4), ('reclaim', 6),
                                 ('reserve_slot', 6), ('activate_slot', 4), ('run_new', 2),
                                 ('measured_switch_0', 4), ('measured_switch_1', 4)):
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
                                   body=symbols[f'fresh_body_{pair}'], frame_bytes=frames[pair]))
        for pair in range(PAIRS):
            require(symbols[f'capture_{pair}'] == 0x400000+(4616+pair*PAIR_WORDS)*8 and
                    symbols['pool_stacks'] + pair*24576 == layout[pair]['stacks'], 'capture or task address drift')
    require(images == IMAGES, 'slot reuse images changed')
    require(len({item['pc'] for item in layout}) == PAIRS, 'shared switch observer')
    last = layout[-1]['top']
    for item in layout:
        start = item['stacks']
        require(start >= last and start % 4096 == 0, 'task stacks overlap')
        last = start + 8192 + selector.SIZE
    require(last <= 0x600000, 'task stack mapping')
    return images, layout, digest(program)


def renewal(name, pair, layout, page, old_stack, raw):
    """Predict the new slot, both visits and the exact bytes for each refusal."""
    def live(owner, key):
        return [0xac31000000000000 ^ (owner << 48) ^ key ^ i for i in range(1, 7)]

    def frame(owner, key):
        values = live(owner, key)
        return [values[int(i)] for i in layout['lanes']] + [layout['pc']]

    _, mode = INPUTS[name]
    cpu = 2*pair + int(mode in (2, 4))
    actor_top = layout['top'] - (1-cpu % 2)*65536
    sizes = layout['frame_bytes']
    witness = actor_top - sizes['sequence'] + 8
    gen = ROUNDS+1
    request = {2: reuse.MAX_GEN-1, 3: gen-2}.get(mode, gen)
    base = layout['stacks']+4096
    top = base+selector.SIZE
    accepted = page[6] == gen and mode in (0, 1)
    started = int(accepted and mode == 0)
    claimed = 2 if started else int(accepted)
    held = (1 << 63) | gen
    idle = (gen << 24) | 512
    committed = (1 << 62) | gen
    activation = [base, held, gen+1, idle, committed] if accepted else [0]*5
    edge = [request*8-4, (request << 24) | 384] if mode == 2 else [0, 0]
    receipt = [mode, cpu, page[0], page[8], request, witness,
               *activation, claimed, 2*started, 1, *edge]
    steps = [0]*96
    if not accepted:
        return receipt + steps, old_stack, claimed, started

    page[6:8] = [committed, 0]
    page[76:80] = [gen+1, base, top, top-64]
    guard = [0x7eed19f00d000000 ^ (pair << 48) ^ (2 << 12) ^ (512+i) for i in range(16)]
    marker = 0x5482bc77003f64d2
    switch = sizes['measured_switch']+56
    control = actor_top - sizes['sequence'] - sizes['run_new'] - switch
    local = top - sizes['fresh_body'] + 16
    saved = top - sizes['fresh_body'] - switch
    for visit in range(claimed):
        key = token(2, cpu, gen+visit+1)
        previous = token(2, cpu, gen+visit)
        selected = page[79]
        page[9] = key
        if not started:
            steps[0] = key
            steps[43], steps[45], steps[47] = selected, cpu, previous
            # A stale probe has acquired its ticket but never executed
            # the pristine function. Its full stack can be predicted.
            pristine = guard + [0]*(2048-len(guard)-2) + [layout['body'], 0]
            return receipt + steps, pristine, claimed, started
        page[9] = (key & ~0xff0000) | (128 if visit else 0)
        page[76], page[79] = gen+2, saved
        peak = 72 + 256 + cpu
        page[peak] = max(page[peak], top-selected)
        marker = ((marker ^ key)*0x100000001b3 + 0x9e3779b97f4a7c15) & selector.MAX
        row = [key, selected, control, saved, local, marker, visit+1, 0 if visit else selected,
               0 if visit else gen+2, 128 if visit else 3, 1, page[9], page[peak], 0]
        row += frame(0, key) + frame(2, key) + live(0, key)
        row += live(2, previous) if visit else [0]*6
        row += [0, 0, 0, selected, saved, cpu, 0, previous]
        steps[visit*48:(visit+1)*48] = row

    # Compiler temporaries remain in inactive frames. Pin all bytes, then
    # independently compare the guard and final saved registers and PC.
    require(digest(raw) == AFTER_RUN[pair], 'different second task stack')
    final = list(struct.unpack('<2048Q', raw))
    pos = (saved-base)//8
    require(final[:16] == guard and final[pos:pos+7] == steps[69:76], 'second task frame')
    return receipt + steps, final, claimed, started


def expected(name, layout, raw):
    case, _ = INPUTS[name]
    snapshots = []
    claims = started = 0
    require(len(raw) == SIZE, 'capture size')
    words = [0]*4616
    words[136:140] = [1]*4
    words[144:169:8] = [2]*4
    words[4608:4612] = [1, 2, 3, 4]
    gen = ROUNDS+1
    pool = layout[0]['stacks']
    controllers = layout[0]['top']-131072
    returned = 0
    active = case == 'active'
    for pair, worker in enumerate(layout):
        sizes = worker['frame_bytes']
        dispatch = sizes['dispatch']+sizes['sequence']
        prior_layout = dict(worker, frame_bytes=dict(sizes, dispatch=dispatch))
        page, trace, total, high = migration.pair_model('normal', pair, prior_layout)
        require(total == ROUNDS and high == 968, 'migration fixture geometry')
        trace[0] = retirement.CASES.index(case)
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
        # The linked conclude stores its volatile witness 24 bytes above RSP.
        local = worker['top'] - dispatch - sizes['conclude'] + 24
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
        pos = retirement.SIZE + pair*selector.SIZE
        fresh = raw[pos:pos+selector.SIZE]
        extra, snapshot, count, ran = renewal(name, pair, worker, page, after, fresh)
        claims += count
        started += ran
        snapshots.extend(snapshot)
        rec = 1536+pair*1536
        words[rec:rec+112] = extra
        off = (pair+1)*512
        words[off:off+512] = page
        words.extend(trace + meta + contents + after)
    words.extend(snapshots)
    stats = dict(switches=4*ROUNDS+4*started, cross_cpu_resumptions=2*(ROUNDS-1),
                 returned_frames=4*ROUNDS-2+3*started,
                 retirements=(0 if active else PAIRS)+started, reclaimed=returned,
                 retained=PAIRS-returned, scrubbed_bytes=returned*selector.SIZE,
                 second_claims=claims, second_entries=started, second_resumptions=started)
    return struct.pack(f'<{WORDS}Q', *words), stats


def verify(raw, model):
    require(raw == model, 'unexpected stack reuse observation')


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
             FIXTURE/'start.S', FIXTURE/'start.ld', retirement.OBSERVER, FIXTURE/'rendezvous.inc.hepta',
             source_dir/'x86_smp_workers_v1.inc.hepta', source_dir/'x86_smp_ready_v1.inc.hepta',
             handoff.SOURCE, reclaim.SOURCE, reuse.SOURCE, OBSERVER]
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
                             'reclaimed', 'retained', 'scrubbed_bytes', 'second_claims',
                             'second_entries', 'second_resumptions')}
    summary = dict(schema='heptakernel.x86-smp-reuse.v1', full_linux_acceptance='HOLD',
                   scope='two fixed stack slots, two CPU pairs, IF clear, PC and Q35 MTTCG',
                   before_sha256=BEFORE, reclaim_object_sha256=reclaim.OBJECT,
                   image_sha256=images, switch_object_sha256=PRIMITIVE, compiler_sha256=selector.COMPILER,
                   source_sha256={f'{p.parent.name}/{p.name}': digest(raw)
                                  for p, raw in zip(paths[1:], sources[1:], strict=True)},
                   second_task_stack_sha256=AFTER_RUN, reuse_object_sha256=reuse.OBJECT,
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
