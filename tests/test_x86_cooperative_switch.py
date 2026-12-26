#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Run native HIA cooperative switches between a Linux thread and 64 retained task stacks."""
import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess
import sys
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import test_x86_task_stack_selector as selector
import test_x86_task_stack_update as update
from test_x86_task_stack_selector import MAX, require, run

HARNESS = HERE / 'fixtures/x86_cooperative_switch.c'
PRIMITIVE = '32040df0b73ecf9919af6b6e70e387b9789fb2176e44eb33612aa875735cdf2a'
FLAGS = ('-Wall', '-Wextra', '-Werror', '-std=c11', '-O2', '-fomit-frame-pointer', '-fPIE')
SAVED = ('r15', 'r14', 'r13', 'r12', 'rbx', 'rbp')
TASKS = 64


def alias(folder, name, raw, expected, exports):
    require(sha256(raw).hexdigest() == expected, 'object mismatch ' + name)
    source = folder / (name + '.raw.o')
    target = folder / (name + '.o')
    source.write_bytes(raw)
    args = [option for i, symbol in enumerate(exports) for option in ('--redefine-sym', f'f{i}={symbol}')]
    run('objcopy', *args, source, target)
    require(not run('nm', '-u', target), 'unexpected imports ' + name)
    names = run('nm', '-g', '--defined-only', target).decode().splitlines()
    require(sorted(line.split()[-1] for line in names) == sorted(exports), 'export inventory ' + name)
    return target


def instructions(path, symbol):
    data = run('objdump', '-d', '-M', 'intel', '--insn-width=16', path).decode()
    lines = data.split('<'+symbol+'>:\n')
    require(len(lines) == 2, 'symbol ' + symbol)
    parsed = []
    for line in lines[1].splitlines():
        if not line:
            break
        parts = line.split('\t')
        require(len(parts) == 3, 'instruction format')
        parsed.append((int(parts[0].strip().rstrip(':'), 16), bytes.fromhex(parts[1]),
                       ' '.join(parts[2].split())))
    require(parsed, 'empty function')
    return parsed


def check_binding(obj, exe):
    original = instructions(obj, 'hia_context_switch')
    body = instructions(exe, 'hia_context_switch')
    wanted = [*('push '+reg for reg in reversed(SAVED)), 'mov QWORD PTR [rdi+0x0],rsp', 'mov rsp,rsi',
              *('pop '+reg for reg in SAVED), 'ret']
    require([op for _, _, op in body] == wanted and
            b''.join(row[1] for row in original) == b''.join(row[1] for row in body) and
            sum(len(row[1]) for row in body) == 31, 'linked HIA switch wrapper')
    observer = instructions(exe, 'measured_switch')
    sites = [i for i, (_, _, op) in enumerate(observer) if op.startswith('call ')]
    require(len(sites) == 1, 'switch observer call inventory')
    index, = sites
    ip, raw, op = observer[index]
    require(op.endswith(' <hia_context_switch>') and len(raw) == 5 and raw[0] == 0xe8 and
            ip+5+int.from_bytes(raw[1:], 'little', signed=True) == body[0][0] and
            observer[index+1][0] == ip+5, 'direct call and return PC')
    # Match actual loads/stores, including the lane offset inside each C array.
    loads, stores = {}, {}
    for label, rows, mapping in (('input', observer[index-6:index], loads),
                                 ('output', observer[index+1:index+7], stores)):
        for _, _, ins in rows:
            pattern = (r'mov (r\w+),QWORD PTR \[rip[+-]0x[0-9a-f]+\]' if label == 'input' else
                       r'mov QWORD PTR \[rip[+-]0x[0-9a-f]+\],(r\w+)')
            hit = re.fullmatch(pattern + rf' # [0-9a-f]+ <switch_{label}(?:\+(0x[0-9a-f]+))?>', ins)
            require(hit is not None, 'missing register observation ' + label)
            offset = int(hit[2] or '0', 16)
            require(offset % 8 == 0 and hit[1] in SAVED, 'unexpected observed register')
            mapping[hit[1]] = offset // 8
    require(loads == stores and sorted(loads.values()) == list(range(6)), 'callee-save lane mapping')
    return str(ip + 5 - observer[0][0]), ''.join(str(loads[k]) for k in SAVED)


def check_trace(raw, rounds):
    rows = raw.decode('ascii').splitlines()
    total = rounds*TASKS
    require(len(rows) == total+1 and raw.endswith(b'\n'), 'row count')
    expected_saved = [64]*TASKS
    local_depth = [None]*TASKS
    markers = [0x123456789abcdef0 ^ i for i in range(1, TASKS+1)]
    peak = 0
    observed = {}
    events = Counter()
    for index, line in enumerate(rows[:-1]):
        turn, cursor = divmod(index, TASKS)
        task = 1+(cursor*17+turn*11) % TASKS
        pos = task-1
        fields = line.split()
        require(len(fields) == 10 and all(s.isdigit() for s in fields), 'field count')
        values = list(map(int, fields))
        require(' '.join(map(str, values)) == line, 'noncanonical fields')
        _, _, _, start, saved, local, _, _, _, _ = values
        key = selector.token(task, 0, turn+2)
        require(start == expected_saved[pos] and start % 16 == (8 if turn else 0), 'resume SP')
        require(24 <= local < saved <= selector.SIZE-128 and saved % 16 == 8, 'stack geometry')
        if not turn:
            local_depth[pos] = local
        require(local == local_depth[pos], 'stack-local moved')
        level = (task+turn) % 4
        require(observed.setdefault(level, saved) == saved, 'nested stack depth')
        expected_saved[pos] = saved
        peak = max(peak, start)
        markers[pos] = ((markers[pos] ^ key)*0x100000001b3 + 0x9e3779b97f4a7c15) & MAX
        action = 128 if turn+1 == rounds else (task+turn) % 3
        events[{0: 'yield', 1: 'early_wake', 2: 'late_wake', 128: 'retire'}[action]] += 1
        require(values == [turn, task, key, start, saved, local, peak, markers[pos], action, turn],
                'selection, task data, lifecycle or peak')
    frames = 2*total
    restored = frames-TASKS
    require(rows[-1] == f'done {frames} {restored}', 'frame totals')
    depths = [observed[level] for level in range(4)]
    require(depths == sorted(set(depths)) and depths[-1] == peak, 'four nested depths')
    return dict(claims=total, switches=frames, first_entries=TASKS, resumed_tasks=total-TASKS,
                saved_frames_checked=frames, returned_frames_checked=restored,
                saved_register_values=6*frames, restored_register_values=6*restored,
                saved_depths=depths, cpu0_sampled_peak=peak, releases=dict(events),
                evidence_sha256=sha256(raw).hexdigest())


def controls(raw, rounds):
    rows = raw.decode('ascii').splitlines()
    changed = [rows[:-2]+rows[-1:], [rows[1], rows[0], *rows[2:]], rows+['done 0 0']]
    # Corrupt one value per column at an actual resumption and an early row.
    for at in (0, TASKS):
        for field in range(10):
            trial = rows.copy()
            line = trial[at].split()
            line[field] = str(int(line[field]) ^ 1)
            trial[at] = ' '.join(line)
            changed.append(trial)
    changed.append([*rows[:-1], 'done 0 0'])
    for trial in changed:
        try:
            check_trace(('\n'.join(trial)+'\n').encode(), rounds)
        except ValueError:
            continue
        raise ValueError('accepted modified switch evidence')
    return len(changed)


def campaign(compiler, switch_object, ready_source, rounds):
    require(2 <= rounds <= 1024, 'round count')
    compiler = compiler.resolve(strict=True)
    require(sha256(compiler.read_bytes()).hexdigest() == selector.COMPILER, 'kernel compiler')
    paths = [switch_object, ready_source, selector.SOURCE, update.SOURCE, HARNESS]
    saved = [path.read_bytes() for path in paths]
    with TemporaryDirectory() as tmp:
        work = Path(tmp)
        switch = alias(work, 'switch', saved[0], PRIMITIVE, ('hia_context_switch',))
        modules = (
            ('ready', selector.READY_OBJECT, ('ready_create', 'ready_wake', 'ready_take', 'ready_finish')),
            ('selector', selector.SELECTOR_OBJECT, ('stack_choose', 'stack_inspect')),
            ('update', update.OBJECT, ('stack_init', 'stack_save')),
        )
        objects = []
        for source, (name, expected, symbols) in zip(saved[1:4], modules, strict=True):
            raw = run(compiler, input=source, env={'PATH': ''})
            require(raw == run(compiler, input=source, env={'PATH': ''}), 'compiler drift ' + name)
            objects.append(alias(work, name, raw, expected, symbols))
        exe = work/'host'
        run('cc', *FLAGS, '-pie', '-Wl,-z,noexecstack,-z,defs', HARNESS, *objects, switch, '-o', exe)
        pc, registers = check_binding(switch, exe)
        digest = sha256(exe.read_bytes()).hexdigest()

        # Alter only the observer's expectations. The native call and both
        # stack pointers still come from the same preflighted program.
        wrong_lane = registers[1] + registers[0] + registers[2:]
        for expected_pc, lanes in ((str(int(pc)+1), registers), (pc, wrong_lane)):
            refusal = subprocess.run([exe, expected_pc, lanes, '2'], capture_output=True, timeout=120)
            require(refusal.returncode == 1 and not refusal.stdout and
                    re.fullmatch(rb'cooperative switch observation failed at [0-9]+\n', refusal.stderr),
                    'incorrect observer accepted')

        def launch():
            process = subprocess.run([exe, pc, registers, str(rounds)], capture_output=True, timeout=120)
            require(process.returncode == 0 and not process.stderr,
                    f'host exit {process.returncode}, {process.stderr[:240]!r}')
            return process.stdout

        evidence = launch()
        result = check_trace(evidence, rounds)
        require(evidence == launch() and sha256(exe.read_bytes()).hexdigest() == digest,
                'repeat execution differs')
        result.update(modified_traces_refused=controls(evidence, rounds), identical_host_runs=2,
                      wrong_observers_refused=2,
                      switch_object_sha256=PRIMITIVE, executable_sha256=digest,
                      source_sha256={p.name: sha256(data).hexdigest() for p, data in zip(paths[1:], saved[1:])},
                      compiler_sha256=selector.COMPILER, callee_save_order=SAVED,
                      rounds=rounds, logical_cpus=1, guest_boots=0, full_linux_acceptance='HOLD')
    require(saved == [path.read_bytes() for path in paths] and
            sha256(compiler.read_bytes()).hexdigest() == selector.COMPILER, 'input drift')
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler', type=Path, required=True)
    parser.add_argument('--ready-source', type=Path, default=selector.READY)
    parser.add_argument('--switch-object', type=Path, required=True)
    parser.add_argument('--rounds', type=int, default=64)
    args = parser.parse_args()
    print(json.dumps(campaign(args.compiler, args.switch_object, args.ready_source, args.rounds),
                     sort_keys=True, indent=2))
