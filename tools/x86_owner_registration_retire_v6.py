#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Native registration retirement after the frozen real IRQ/IRET lifecycle.

Old stacks remain allocated. Epoch exhaustion disables valid registration
copies; a nonzero tombstone and exact CAS clear the original roots.
"""
from __future__ import annotations
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
from unittest.mock import patch
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import x86_owner_terminal_restore_build_v5 as v5
SOURCE = 'src/x86_owner_registration_retire_v6.hepta'
FIXTURE = 'tests/fixtures/x86_owner_registration_retire_v6.S'
PARENT_SOURCE = 'src/x86_owner_terminal_teardown_v4.hepta'
PARENT_FIXTURE = 'tests/fixtures/x86_owner_terminal_restore_v5.S'
TOMBSTONE = 0x3652495445524b48
EXHAUSTED = (1 << 64) - 2
OLD_CORE = 113865
OLD_CORE_SHA256 = 'f22a57db22be1018f6a5c7db9d3bde158e697a39509e09b4fa89afa0106b597c'
SOURCE_SHA256 = 'b3a35feb7f0e0fbe3285800a99bade1320cb5a2d1951b12a81de95af799c7fcc'
CASE_NAMES = ('native', 'wrong-generation', 'partial-clear')
OBJECT_SHA256 = {'native': '6c34b1b7d058f1be7e34a8f16efa64cb6b44d12a5c73288e83d1910fc1434477',
    'wrong-generation': '6c34b1b7d058f1be7e34a8f16efa64cb6b44d12a5c73288e83d1910fc1434477',
    'partial-clear': 'c2ffbe8852a52552816f5ceec9a414d46b0f84585ad8347fbc553148a4dfd600'}
require, identity, read, write = v5.require, v5.identity, v5.read, v5.write


def sha(raw): return hashlib.sha256(raw).hexdigest()


def aliases(repository=ROOT):
    result = json.loads((Path(repository) / 'compatibility/x86-owner-current-frame-caller-v1-link.json').read_bytes())['owner_protocol']['symbol_renames']
    result.update(f28='hia_owner_terminal_bank_scan_private', f29='hia_owner_terminal_quiet',
        f30='hia_owner_terminal_release', f31='hia_owner_terminal_quiesce_v3',
        f32='hia_owner_terminal_detach_v3', f33='hia_owner_terminal_hardware_guard_v3',
        f34='hia_owner_terminal_gate_v3', f35='hia_owner_terminal_idt_v3',
        f36='hia_owner_terminal_detach_idtr_v4', f37='hia_owner_terminal_idtr_admit_v4',
        f38='hia_owner_registration_retire_v6', f39='hia_owner_registration_words_v6',
        f40='hia_owner_registration_roots_v6')
    return result


def calls(case='native'):
    """ABI stimuli checked against actual traced registers and returns."""
    require(case in CASE_NAMES, 'Unknown registration case')
    base = ['owner_registration', 4, 8, 'owner_terminal_failure', 'owner_terminal_v4_idtr_scratch']
    before = []
    for name, index, value in [('stale_epoch', 1, 6), ('stale_generation', 2, 7),
        ('wrong_sink', 3, 'owner_terminal_failure+1'), ('scratch_alias', 4, 'idt'),
        ('copied_registration', 0, 'owner_terminal_registration_after')]:
        args = list(base); args[index] = value
        before.append(dict(name=name, function='f38', args=args, result=1, phase='pre'))
    args = list(base)
    if case == 'wrong-generation': args[2] = 7
    before.append(dict(name='retire', function='f38', args=args,
                      result={'native': 0, 'wrong-generation': 1, 'partial-clear': 2}[case], phase='main'))
    if case != 'native': return before
    after = []
    def put(name, function, args, result=0):
        after.append(dict(name=name, function=function, args=args, result=result, phase='post'))
    for tag, registration in [('original', 'owner_registration'), ('copy', 'owner_terminal_registration_after')]:
        put('initialize_' + tag, 'f19', [registration, 'owner_epoch', 'task0_frame', 'task0_stack_top', 'task1_stack_top'])
        for label, epoch, op in [('acquire4', 4, 0), ('release3', 3, 1), ('exhausted', EXHAUSTED, 0),
            ('last_odd', EXHAUSTED - 1, 1), ('zero', 0, 0), ('wrap', (1 << 64) - 1, 1)]:
            put(label + '_' + tag, 'f21', [registration, epoch, op])
        put('capture_' + tag, 'f17', [registration, 8, 3, 'task0_stack_top-160', 'owner_v6_capture', 'owner_v6_decision'])
        put('capture_leased_' + tag, 'f22', [registration, 8, 3, 'task0_stack_top-160', 'owner_v6_capture', 'owner_v6_decision'])
        put('mutate_' + tag, 'f25', [registration, 8, 3, 'task0_stack_top-160', 'task1_stack_top-160'], 6 if tag == 'original' else 9)
        put('select_' + tag, 'f26', [registration, 8, 3, 'task0_stack_top-160'])
        put('terminal_release_' + tag, 'f30', [registration, 3])
        put('detach_' + tag, 'f32', [registration, 'hia_irq_entry', 'frame_ud_handler', 'irq_dispatch', 'owner_terminal_failure'], 1)
        put('detach_idtr_' + tag, 'f36', [registration, 'hia_irq_entry', 'frame_ud_handler', 'irq_dispatch', 'owner_terminal_failure', 'owner_terminal_v4_idtr_scratch'], 1)
    put('initialize_fresh', 'f19', ['owner_v6_fresh_registration', 'owner_epoch', 'task0_frame', 'task0_stack_top', 'task1_stack_top'])
    put('raw_park', 'f0', ['task0_frame', 'task0_stack_top-160', 'task0_stack+8', 'task0_stack_top'], 11)
    put('raw_take', 'f1', ['task1_frame', 'task1_stack_top-160', 'task1_stack+8', 'task1_stack_top'], 11)
    put('raw_transfer', 'f2', ['task0_frame', 'task0_stack_top-160', 'task0_stack_top', 'task1_frame', 'task1_stack_top-160', 'task1_stack_top'], 11)
    put('raw_publish', 'f3', ['active_task', 8, 'task0_frame', 'task0_stack_top-160', 'task1_frame'], 11)
    put('raw_select', 'f4', ['active_task', 8, 'task0_frame', 'task1_frame'])
    put('quiesce_again', 'f31', [1], 1)
    put('retire_again', 'f38', base, 1)
    for task in (0,1):
        put('retained_frame_predicate_'+str(task), 'f27', [f'task{task}_stack_top-160', f'task{task}_stack_top', f'task{task}_loop', f'task{task}_end', task], 1)
    put('quiet_predicate', 'f29', [], 0)
    return before + after


def argument(value, symbols):
    if type(value) is int: return value
    match = re.fullmatch(r'([A-Za-z_][A-Za-z_0-9]*)([+-][0-9]+)?', value)
    require(match is not None and match[1] in symbols, 'Invalid native argument specification')
    return symbols[match[1]] + int(match[2] or 0)


def fixture_text(parent, case='native', repository=ROOT):
    """One explicit branch extends v5; all other original caller bytes remain."""
    marker = "    outb %al,$0xe9\nowner_terminal_halt:\n"
    require(parent.count(marker) == 1, 'Frozen terminal extension site differs')
    prefix = parent.replace(marker, "    outb %al,$0xe9\n    jmp owner_v6_entry\nowner_terminal_halt:\n", 1)
    program = calls(case)
    rows = ['\n/* Additive v6: old task stacks remain permanently allocated. */',
        '.global owner_v6_original_bss_end', 'owner_v6_original_bss_end:',
        '.section .text.owner_terminal,"ax"', '.code64', '.global owner_v6_entry',
        'owner_v6_entry:', '    leaq owner_terminal_control_stack_top(%rip),%rax',
        '    cmpq %rax,%rsp', '    jne owner_v6_failure', '    cld',
        '    leaq pml4(%rip),%rsi', '    leaq owner_v6_before(%rip),%rdi',
        '    leaq owner_v6_original_bss_end(%rip),%rcx', '    subq %rsi,%rcx', '    shrq $3,%rcx', '    rep movsq']
    regs = ('rdi', 'rsi', 'rdx', 'rcx', 'r8', 'r9')
    for row in program:
        for reg, value in zip(regs, row['args']):
            rows.append(f'    movabsq ${value},%{reg}' if type(value) is int else f'    leaq {value}(%rip),%{reg}')
        name = 'owner_v6_' + row['name']
        rows += ['    jmp ' + name + '_call', f'.global {name}_call,{name}_return', name + '_call:',
            '    call ' + aliases(repository)[row['function']], name + '_return:',
            f'    movq %rax,{name}_result(%rip)', f'    cmpq ${row["result"]},%rax',
            '    jne owner_v6_failure', '    leaq owner_registration(%rip),%rsi',
            f'    leaq {name}_state(%rip),%rdi', '    movl $10,%ecx', '    rep movsq',
            '    movq owner_epoch(%rip),%rax', '    stosq', '    leaq task0_frame(%rip),%rsi',
            '    movl $3,%ecx', '    rep movsq', '    leaq owner_terminal_v4_idtr_scratch(%rip),%rsi',
            '    movl $2,%ecx', '    rep movsq']
    marker = {'native': 'R', 'wrong-generation': 'G', 'partial-clear': 'Q'}[case]
    rows += ['    jmp owner_v6_done', '.global owner_v6_done,owner_v6_halt', 'owner_v6_done:',
        f"    movb $'{marker}',%al", '    outb %al,$0xe9', 'owner_v6_halt:', '    hlt', '    jmp owner_v6_halt',
        '.global owner_v6_failure,owner_v6_failure_halt', 'owner_v6_failure:', '    cli',
        "    movb $'F',%al", '    outb %al,$0xe9', 'owner_v6_failure_halt:', '    hlt',
        '    jmp owner_v6_failure_halt', '.section .bss.owner_terminal,"aw",@nobits',
        '.balign 16', 'owner_v6_before: .skip 262144', 'owner_v6_fresh_registration: .skip 80',
        'owner_v6_capture: .skip 304', 'owner_v6_decision: .skip 624']
    for row in program:
        name = 'owner_v6_' + row['name']
        rows += [name + '_result: .skip 8', name + '_state: .skip 128']
    return prefix + '\n'.join(rows) + '\n'


def source_variant(raw, case):
    require(case in CASE_NAMES, 'Unknown source control')
    if case != 'partial-clear': return raw
    body = raw[raw.index(b'fn f38('):raw.index(b'fn f39(')]
    start = body.index(b'block clear_parked('); end = body.index(b'block clear_registration(')
    part = body[start:end]
    require(part.count(b'{"value":65536}') == 1, 'Partial-clear mutation site differs')
    return raw.replace(part, part.replace(b'{"value":65536}', b'{"value":65544}', 1), 1)


def source_binding(repository=ROOT):
    repository = Path(repository)
    old = (repository / PARENT_SOURCE).read_bytes(); raw = (repository / SOURCE).read_bytes()
    require(sha(old) == '5fb06ec3a5c2088ea1decfee52c0db95f0e4f4785cb9a00a08e28a62fe2480f1', 'Frozen v4 source changed')
    header, exports, body = old.split(b'\n', 2)
    expected = header + b'\n' + exports[:-1] + b',f38)\n' + body
    require(sha(raw) == SOURCE_SHA256, 'Qualified native registration source changed')
    require(raw.startswith(expected), 'Original 38 HIA function bodies changed')
    require(re.findall(rb'^fn (f[0-9]+)\(', raw, re.M) == [f'f{i}'.encode() for i in range(41)], 'v6 function inventory differs')
    parent = (repository / PARENT_FIXTURE).read_text()
    require(sha(parent.encode()) == '2e5f6e01dbd792062b97fc115c1388c37ceb6992d87e10b913c082bc403a67f0', 'Frozen v5 fixture changed')
    require((repository / FIXTURE).read_text() == fixture_text(parent, repository=repository), 'v6 fixture source derivation differs')
    return dict(unchanged_original_function_bodies=38, appended_functions=['f38','f39','f40'],
        original_source_sha256=sha(old), source_sha256=sha(raw), new_tail_sha256=sha(raw[len(expected):]),
        original_caller_sha256=sha(parent.encode()), source=identity(repository / SOURCE),
        caller=identity(repository / FIXTURE), original_private_core_bytes=OLD_CORE,
        terminal_epoch=EXHAUSTED, tombstone=TOMBSTONE, generation_preserved=8,
        physical_reclamation_claimed=False, production_default_changed=False)


def run(command, folder, name, timeout=120):
    command = [str(v) for v in command]
    result = subprocess.run(command, cwd=folder, capture_output=True, timeout=timeout,
                            env=dict(os.environ, LC_ALL='C'))
    out, err = Path(folder) / (name + '.stdout'), Path(folder) / (name + '.stderr')
    out.write_bytes(result.stdout); err.write_bytes(result.stderr)
    row = dict(command=command, cwd=str(Path(folder).resolve()), returncode=result.returncode,
               stdout=identity(out), stderr=identity(err))
    write(Path(folder) / (name + '.json'), row)
    require(result.returncode == 0 and not result.stderr, 'Native build command failed: ' + name)
    return row


def compile_native(source, compiler, output, attempts):
    """Append attempted execution before admission, retaining diagnostics on fail."""
    output = Path(output); output.mkdir()
    inp = output / 'input.hepta'; inp.write_bytes(source)
    row = dict(command=[str(compiler)], input=identity(inp), actual_process_started=False,
               cwd=str(output), env={'PATH': '', 'LC_ALL': 'C'})
    attempts.append(row)
    process = None
    try:
        process = subprocess.Popen([str(compiler)], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, cwd=output, env={'PATH': '', 'LC_ALL': 'C'})
        row['actual_process_started'] = True
        out, err = process.communicate(source, timeout=180)
        row['returncode'] = process.returncode
        (output / 'object.o').write_bytes(out); (output / 'stderr').write_bytes(err)
        row.update(object=identity(output / 'object.o'), stderr=identity(output / 'stderr'))
        require(process.returncode == 0 and not err, 'Pinned compiler refused native source')
        v5.MODULES['test_x86_owner_current_frame_qemu'].native_object(out)
    except Exception as exc:
        row['error'] = str(exc)
        if process is not None and process.poll() is None:
            process.kill(); out, err = process.communicate()
            (output / 'object.o').write_bytes(out); (output / 'stderr').write_bytes(err)
            row.update(returncode=process.returncode, object=identity(output / 'object.o'), stderr=identity(output / 'stderr'))
        raise
    finally:
        write(output / 'compile.json', row)
    return row


def repeated_native(source, compiler, output, attempts, renames, tools):
    output = Path(output); output.mkdir()
    rows = [compile_native(source, compiler, output / ('repeat-' + str(i)), attempts) for i in (1, 2)]
    raw = read(rows[0]['object'])
    require(raw == read(rows[1]['object']), 'Repeated native provider bytes differ')
    target = output / 'provider.o'
    rename = output / 'renames.txt'
    rename.write_text(''.join(k + ' ' + v + '\n' for k, v in sorted(renames.items())))
    command = [tools['objcopy']['path']]
    if renames: command += ['--redefine-syms=' + str(rename)]
    command += [rows[0]['object']['path'], str(target)]
    build = run(command, output, 'alias')
    v5.MODULES['test_x86_owner_current_frame_qemu'].alias_relation(raw, target.read_bytes(), renames)
    return dict(object=identity(target), compilations=rows, symbol_renames=renames, alias_command=build,
                source_sha256=sha(source), native_source_bytes=len(source))


def shared_providers(repository, compiler, rf_compiler, folder, attempts, tools):
    folder = Path(folder); folder.mkdir()
    original = v5.MODULES['test_x86_owner_current_frame_qemu']
    result = {}
    for name, (source, source_hash, object_hash, rename) in original.PROVIDERS.items():
        raw = (Path(repository) / source).read_bytes()
        require(sha(raw) == source_hash, 'Frozen native provider source changed: ' + name)
        result[name] = repeated_native(raw, rf_compiler if name == 'irq' else compiler,
                                      folder / name, attempts, rename, tools)
        require(result[name]['compilations'][0]['object']['sha256'] == object_hash,
                'Locked native provider object changed: ' + name)
    result['old_owner'] = repeated_native((Path(repository) / PARENT_SOURCE).read_bytes(), compiler,
        folder / 'old_owner', attempts, aliases(repository), tools)
    return result


def build_case(repository, case, compiler, shared, folder, attempts, tools):
    repository, folder = Path(repository), Path(folder); folder.mkdir()
    native = source_variant((repository / SOURCE).read_bytes(), case)
    owner = repeated_native(native, compiler, folder / 'owner', attempts, aliases(repository), tools)
    require(owner['compilations'][0]['object']['sha256'] == OBJECT_SHA256[case], 'Qualified v6 object differs')
    original = v5.MODULES['test_x86_owner_current_frame_qemu']
    _, old_text, old_exports = original.native_object(read(shared['old_owner']['object']))
    _, text, exports = original.native_object(read(owner['object']))
    require(text['data'][:OLD_CORE] == old_text['data'][:OLD_CORE] and
            min(r['value'] for r in old_exports.values()) == OLD_CORE,
            'Original complete private core changed')
    fixture = folder / 'observer.S'
    fixture.write_text(fixture_text((repository / PARENT_FIXTURE).read_text(), case, repository))
    obj, guest, image = (folder / p for p in ('observer.o', 'guest.elf', 'guest32.elf'))
    providers = {k: shared[k] for k in ('schedule', 'restore', 'irq')}; providers['owner'] = owner
    commands = [run([tools['cc']['path'], '-m64', '-c', '-nostdlib', '-fno-pie', fixture, '-o', obj], folder, 'assemble'),
        run([tools['ld']['path'], '-nostdlib', '-z', 'noexecstack', '-z', 'max-page-size=0x1000', '-T',
             repository / original.LINKER, '-o', guest, obj,
             *[providers[k]['object']['path'] for k in ('schedule', 'restore', 'irq', 'owner')]], folder, 'link'),
        run([tools['objcopy']['path'], '-O', 'elf32-i386', guest, image], folder, 'elf32')]
    bound = image_binding(guest, image, obj, providers, repository, tools, case)
    return dict(case=case, fixture=identity(fixture), observer=identity(obj), guest=identity(guest),
        image=identity(image), providers=providers, commands=commands, binding=bound,
        original_private_core_sha256=sha(text['data'][:OLD_CORE]), original_private_core_bytes=OLD_CORE)


def image_binding(guest, image, observer, providers, repository, tools, case):
    original_layout = v5.native_layout
    def retained_layout(image_data, decoded, native):
        lower = native['address'] + OLD_CORE
        upper = min(row['address'] for row in native['exports'].values())
        # Frozen v5 scans to its original first wrapper. New private functions
        # now occupy that interval; bound its analysis to the unchanged core.
        retained = {at: row for at, row in decoded.items() if not lower <= at < upper}
        return original_layout(image_data, retained, native)
    with patch.object(v5, 'native_layout', retained_layout):
        old = v5.image_binding(guest, image, observer, providers, repository, tools)
    symbols = old['symbols']; points = dict(old['points'])
    whole = v5.MODULES['test_x86_owner_current_frame_qemu'].native_object(read(providers['owner']['object']))[1]['data']
    require(sha(whole[:OLD_CORE]) == OLD_CORE_SHA256, 'Frozen original native core changed')
    original = v5.MODULES['test_x86_owner_current_frame_qemu']
    decoded = original.decoded_rows(guest, tools)
    def point(name, address):
        found = [k for k, v in points.items() if v == address]
        if found: return found[0]
        points[name] = address; return name
    entries, direct = {}, []
    for row in calls(case):
        stem = 'owner_v6_' + row['name']; at = symbols[stem + '_call']
        code, op, _ = decoded[at]; target = symbols[aliases(repository)[row['function']]]
        require(op in ('call','callq') and len(code) == 5 and code[0] == 0xe8 and
            at + 5 + int.from_bytes(code[1:], 'little', signed=True) == target and
            symbols[stem + '_return'] == at + 5, 'v6 direct native CALL differs: ' + row['name'])
        entry_name = point('v6-' + row['function'] + '-enter', target)
        entries[row['function']] = entry_name
        point('v6-' + row['name'] + '-call', at)
        point('v6-' + row['name'] + '-return', at + 5)
        direct.append(dict(row, address=at, return_address=at+5, target=target, hex=code.hex(), entry_point=entry_name))
    point('v6-entry', symbols['owner_v6_entry']); point('v6-done', symbols['owner_v6_done'])
    point('v6-failure', symbols['owner_v6_failure'])
    native = old['native']['owner']; public = native['exports']['hia_owner_registration_retire_v6']
    wrapper_calls = [(a, row[0]) for a, row in decoded.items() if public['address'] <= a < public['address'] + public['bytes'] and row[1] in ('call','callq')]
    require(len(wrapper_calls) == 1, 'v6 export wrapper call count differs')
    at, code = wrapper_calls[0]; body = at + 5 + int.from_bytes(code[1:], 'little', signed=True)
    require(body == native['address'] + OLD_CORE, 'v6 body does not follow unchanged private core')
    point('v6-retire-body', body)
    require(symbols['owner_v6_original_bss_end'] <= symbols['owner_v6_before'] and
        0 < symbols['owner_v6_original_bss_end'] - symbols['pml4'] <= 262144 and
        (symbols['owner_v6_original_bss_end'] - symbols['pml4']) % 8 == 0,
        'v6 complete prior BSS observation overlaps or overflows')
    old.update(points=points, original_points=old['points'], v6_calls=direct,
        v6_retire_wrapper=dict(entry=public['address'], bytes=public['bytes'], body=body,
            private_call=at, private_return=at+5), v6_source_derivation=source_binding(repository),
        v6_case=case, original_v5_source_derivation_only=old.pop('source_derivation'))
    return old


def execution(raw, binding, cpu):
    irq = v5.MODULES['x86_owner_current_frame_guest_evidence']
    first = v5.MODULES['x86_owner_terminal_evidence']
    second = v5.MODULES['x86_owner_terminal_release_evidence_v2']
    fourth = v5.MODULES['x86_owner_terminal_teardown_evidence_v4']
    fifth = v5.MODULES['x86_owner_terminal_restore_evidence_v5']
    points, symbols = binding['points'], binding['symbols']
    text, icount = first.icount_retries(raw.decode(), points)
    observed, skipped, all_traces = second.records(text, points)
    starts = [r['log_offset'] for r in all_traces if r['boundary'] == 'v6-entry']
    require(starts, 'No actual post-v5 registration boundary')
    split = min(starts)
    prefix = text[:split]
    prior = fifth.execution(prefix.encode(), binding['original_points'], symbols, cpu, binding['internal_calls'])
    suffix = [r for r in observed if r['log_offset'] >= split]
    require(suffix and suffix[0]['boundary'] == 'v6-entry' and suffix[-1]['boundary'] == 'v6-done' and
            sum(r['boundary'] == 'v6-entry' for r in suffix) == 1 and
            not irq.EVENT.search(text[split:]), 'Registration execution interrupted or failed')
    top = symbols['owner_terminal_control_stack_top']
    for row in suffix:
        state = row['cpu']; irq.kernel_cpu(state, symbols, interrupts=False)
        require(all(state[k] == cpu[k] for k in irq.CONTROL_FIELDS) and
            symbols['owner_terminal_control_stack'] + 8 <= state['rsp'] <= top and
            fourth.idtr_state(text[row['log_offset']:row['raw_end']]) == dict(base=symbols['idt'], limit=4095),
            'Registration execution left admitted control context')
    at = 1; transactions = []
    private = fifth.INTERNAL_POINTS | {'v6-retire-body'}
    for call in binding['v6_calls']:
        name = call['name']; begin, end = 'v6-' + name + '-call', 'v6-' + name + '-return'
        require(at < len(suffix) and suffix[at]['boundary'] == begin, 'Registration native call missing or reordered: ' + name)
        stop = at + 1
        while stop < len(suffix) and suffix[stop]['boundary'] != end: stop += 1
        group = suffix[at:stop+1]
        require(stop < len(suffix) and len(group) >= 3 and group[1]['boundary'] == call['entry_point'] and
                all(r['boundary'] in private for r in group[2:-1]), 'Unaccounted registration native record: ' + name)
        caller, public, returned = group[0]['cpu'], group[1]['cpu'], group[-1]['cpu']
        wanted = tuple(argument(a, symbols) for a in call['args'])
        require(tuple(public[r] for r in ('rdi','rsi','rdx','rcx','r8','r9')[:len(wanted)]) == wanted and
                caller['rsp'] == returned['rsp'] == top and public['rsp'] == top - 8 and
                all(caller[r] == public[r] for r in fifth.REGISTERS) and caller['rfl'] == public['rfl'] and
                returned['rax'] == call['result'], 'Registration ABI argument/result differs: ' + name)
        require(all(caller[r] == returned[r] for r in ('rbx','rbp','r12','r13','r14','r15')),
                'Native registration call changed callee-preserved registers')
        bodies = [r for r in group if r['boundary'] == 'v6-retire-body']
        require(len(bodies) == (1 if call['function'] == 'f38' else 0), 'Native retire body count differs')
        transactions.append(dict(name=name, function=call['function'], phase=call['phase'], args=list(wanted),
            result=returned['rax'], rows=group))
        at = stop + 1
    require(at == len(suffix) - 1 and suffix[-1]['cpu']['rsp'] == top,
            'Unexpected native registration suffix after final checked operation')
    return dict(prior=prior, registration_transactions=transactions, actual_registration_phase_calls=len(transactions),
        actual_native_retire_calls=sum(r['function'] == 'f38' for r in transactions),
        prefix_sha256=sha(prefix.encode()), normalized_trace_sha256=sha(text.encode()),
        unexecuted_icount_notifications=icount, unexecuted_stopped_notifications=skipped,
        complete_original_v5_execution_prefix_validated=True, no_post_handoff_interrupts=True,
        physical_reclamation_claimed=False)


def physical(snapshot, binding, executed):
    irq = v5.MODULES['x86_owner_current_frame_guest_evidence']
    first = v5.MODULES['x86_owner_terminal_evidence']
    third = v5.MODULES['x86_owner_terminal_teardown_evidence_v3']
    fourth = v5.MODULES['x86_owner_terminal_teardown_evidence_v4']
    fifth = v5.MODULES['x86_owner_terminal_restore_evidence_v5']
    s = binding['symbols']; case = binding['v6_case']
    cpu = irq.cpu_state(snapshot['cpu_text'])
    require(cpu == snapshot['cpu'] and cpu['hlt'] == 1 and cpu['rip'] == s['owner_v6_halt'] + 1 and
            cpu['rsp'] == s['owner_terminal_control_stack_top'], 'Registration guest did not halt on control stack')
    irq.kernel_cpu(dict(cpu, hlt=0), s, interrupts=False)
    require(fourth.idtr_state(snapshot['cpu_text']) == dict(base=s['idt'], limit=4095), 'Final actual IDTR differs')
    require([d['name'] for d in snapshot['dumps']] == ['image','bss'], 'Physical snapshot inventory differs')
    image_row, bss_row = snapshot['dumps']
    image, bss = read(image_row['file']), read(bss_row['file'])
    require((image_row['address'], image_row['bytes'], len(image)) ==
            (s['__kernel_start'], s['__bss_start']-s['__kernel_start'], s['__bss_start']-s['__kernel_start']) and
            (bss_row['address'], bss_row['bytes'], len(bss)) ==
            (s['__bss_start'], s['__bss_end']-s['__bss_start'], s['__bss_end']-s['__bss_start']),
            'Complete physical dump extents differ')
    for section in binding['immutable_sections']:
        at = section['address'] - image_row['address']
        require(0 <= at and at + section['bytes'] <= len(image) and
                image[at:at+section['bytes']] == irq.loaded_section_bytes(section, s),
                'Loaded complete immutable section changed: ' + section['name'])
    def get(name, count=8, data=bss):
        address = s[name] if isinstance(name, str) else name
        at = address - s['__bss_start']
        require(0 <= at and at + count <= len(data), 'Physical read outside bound BSS')
        return data[at:at+count]
    def word(name, data=bss): return struct.unpack('<Q', get(name, data=data))[0]
    prefix_bytes = s['owner_v6_original_bss_end'] - s['pml4']
    before = get('owner_v6_before', prefix_bytes)
    require(get(s['owner_v6_before'] + prefix_bytes, 262144-prefix_bytes) == bytes(262144-prefix_bytes),
            'Complete pre-retirement observation overflowed')
    registration = struct.pack('<10Q', 3544411269800087368, 1, s['owner_epoch'], s['active_task'],
        s['task0_frame'], s['task1_frame'], 0, 1, s['task0_stack_top'], s['task1_stack_top'])
    triad = struct.pack('<3Q', 0, s['task1_stack_top'] - 160, 8)
    descriptor = struct.pack('<HQ6x', 4095, s['idt'])
    live_state = registration + struct.pack('<Q', 4) + triad + descriptor
    require(len(live_state) == 128 and get('owner_registration',80,before) == registration and
            get('task0_frame',24,before) == triad and word('owner_epoch',before) == 4,
            'Observed pre-retirement live roots differ')
    retired_registration = struct.pack('<Q', TOMBSTONE) + bytes(72)
    retired_triad = struct.pack('<3Q',0,0,8)
    if case == 'native':
        final_registration, final_triad, final_epoch = retired_registration, retired_triad, EXHAUSTED
    elif case == 'partial-clear':
        final_registration, final_triad, final_epoch = struct.pack('<Q',TOMBSTONE)+registration[8:], triad, EXHAUSTED
    else:
        final_registration, final_triad, final_epoch = registration, triad, 4
    final_state = final_registration + struct.pack('<Q', final_epoch) + final_triad + descriptor
    for call in binding['v6_calls']:
        name = 'owner_v6_' + call['name']
        expected = live_state if call['phase'] == 'pre' else final_state
        require(word(name+'_result') == call['result'] and get(name+'_state',128) == expected,
                'Native result or exact immediate roots differ: ' + call['name'])
    require(get('owner_registration',80) == final_registration and get('task0_frame',24) == final_triad and
            word('owner_epoch') == final_epoch, 'Final live ownership roots differ')
    # Every old byte is compared. Only the declared roots and active control
    # stack interior can change; neither old task allocation is exempted.
    expected = bytearray(before)
    patches = [('owner_registration',final_registration), ('task0_frame',final_triad),
               ('owner_epoch',struct.pack('<Q',final_epoch))]
    for name, raw in patches:
        at = s[name] - s['pml4']; expected[at:at+len(raw)] = raw
    low = s['owner_terminal_control_stack'] + 8 - s['pml4']
    high = s['owner_terminal_control_stack_top'] - s['pml4']
    expected[low:high] = bss[low:high]
    require(bss[:prefix_bytes] == expected, 'An unrelated original byte or permanent task stack changed')
    for name, count in [('owner_v6_fresh_registration',80), ('owner_v6_capture',304), ('owner_v6_decision',624)]:
        require(get(name,count) == bytes(count), 'Refused original entry wrote output storage: ' + name)
    exact = {'owner_terminal_stage':6, 'owner_terminal_requested':1, 'owner_terminal_fault':0,
        'owner_terminal_origin_task':0, 'owner_terminal_origin_rsp':s['task0_stack_top'],
        'owner_terminal_entry_rsp':s['owner_terminal_control_stack_top'], 'owner_terminal_generation':8,
        'owner_terminal_generation_after':8, 'owner_terminal_epoch_before':3, 'owner_terminal_epoch_after':4,
        'owner_terminal_quiet_before_result':0, 'owner_terminal_release_result':4,
        'owner_terminal_stale_result':0, 'owner_terminal_quiet_after_result':0,
        'owner_lease_phase':3, 'owner_lease_failure_phase':0, 'owner_lease_held':3,
        'owner_lease_free_expected':2, 'owner_lease_prior':7, 'active_task':8,
        'interrupt_count':8, 'captured_frames':8, 'actual_switches':8, 'native_owner_publications':8,
        'eoi_status':0, 'handler_bad':0, 'irq_dispatch_slot':s['owner_terminal_failure'],
        'owner_terminal_control_stack':0x123456780badcafe, 'owner_terminal_control_stack_top':0x87654321c001d00d,
        'owner_registration_guard_lo':0x31415926, 'owner_registration_guard_hi':0x27182818,
        'owner_epoch_guard_lo':0x16180339, 'owner_epoch_guard_hi':0x14142135,
        'owner_terminal_dirty_result':0, 'owner_terminal_dirty_epoch_before':3,
        'owner_terminal_dirty_epoch_after':3, 'owner_terminal_dirty_lvt_before':0x51, 'owner_terminal_dirty_lvt_after':0x51}
    for name, value in exact.items(): require(word(name) == value, 'Original lifecycle field differs: ' + name)
    require(get('owner_terminal_registration_before',80) == get('owner_terminal_registration_after',80) == registration and
        get('owner_terminal_triad_before',24) == get('owner_terminal_triad_after',24) == triad,
        'Actual original retained observations differ')
    hardware = executed['prior']['irq']['hardware']; stack_receipts = []
    for task in (0,1):
        name = 'task%d' % task; raw = get(name+'_stack',16392)
        require(raw == get('owner_terminal_'+name+'_before',16392) == get('owner_terminal_'+name+'_after',16392) and
            word(name+'_stack') == 0x12345678 and word(name+'_stack_top') == 0x23456789 and
            word(name+'_progress') == word('owner_terminal_progress%d'%task) > 0,
            'Permanent task bytes changed or task progressed after handoff')
        events = [r for r in hardware if r['task'] == task]
        require(events and get(s[name+'_stack_top']-160,160).hex() == events[-1]['frame_hex'],
                'Retained task frame differs from its last genuine IRQ')
        stack_receipts.append(dict(task=task, bytes=16392, sha256=sha(raw), allocation_released=False))
    handoff = executed['prior']['native_restore_handoff']
    old_effect = fifth.stack_effects(get('owner_terminal_v5_pre_call_stack',16392), get('task0_stack',16392),
        s['task0_stack'], fifth.old_stack_writes(handoff,binding['internal_calls']['restore']))
    require(word('owner_terminal_v5_reserved_rsp') == handoff['reserved_rsp'], 'Retained native CALL reservation differs')
    require(get('idt',4096) == third.gate(s['owner_terminal_failure'])*256,
            'An active IDT route points to an old continuation')
    for name,wanted in {'pml4':{0:s['pdpt']|3},'pdpt':{0:s['pd0']|3,3:s['pd3']|3},
        'pd0':{n:n*0x200000|0x83 for n in range(512)},'pd3':{503:0xfee0009b}}.items():
        for index,value in enumerate(struct.unpack('<512Q',get(name,4096))):
            wanted_value=wanted.get(index,0); mask=(0x60 if name in ('pd0','pd3') else 0x20) if wanted_value else 0
            require(value & ~mask == wanted_value, 'Identity page table changed: '+name)
    contexts = [first.quiet_context(list(struct.unpack('<26Q',get('owner_terminal_context_'+suffix,208))))
                for suffix in ('before','after')]
    masks = re.findall(r'pic[01]:[^\r\n]*\bimr=([0-9a-f]+)',snapshot['pic_text'],re.I)
    require(len(masks)==2 and all(int(v,16)==255 for v in masks),'Stopped PIC masks differ')
    native_prerequisites = physical_prerequisites(get, word, s, executed)
    return dict(status='PASS', registration_tombstoned=case!='wrong-generation',
        all_original_registration_fields_cleared=case=='native', both_saved_frame_roots_cleared=case=='native',
        final_epoch=final_epoch, generation_preserved=8, quarantine_after_partial_clear=case=='partial-clear',
        successful_registration_retirements=int(case=='native'),
        precondition_refusals=sum(row['function']=='f38' and row['result']==1 for row in binding['v6_calls']),
        original_prefix_bytes=prefix_bytes, unrelated_original_bytes_compared=prefix_bytes-(high-low)-112,
        pre_retirement_bss_sha256=sha(before), original_final_bss_sha256=sha(bss[:prefix_bytes]),
        native_restore_old_stack=old_effect, task_stacks=stack_receipts, quiet_contexts=contexts,
        native_prerequisites=native_prerequisites, old_task_storage_remains_allocated=True,
        physical_reclamation_claimed=False, allocator_placement_qualified=False)


def physical_prerequisites(get, word, s, executed):
    third = v5.MODULES['x86_owner_terminal_teardown_evidence_v3']
    fourth = v5.MODULES['x86_owner_terminal_teardown_evidence_v4']
    expected = struct.unpack('<I',get('expected_count',4))[0]
    require(executed['prior']['quiesce_expected_count']==expected,'Traced source quiesce argument differs from actual memory')
    for name,value in {'quiesce_refuse_argument':expected+1,'quiesce_argument':expected,
        'quiesce_refuse_result':1,'quiesce_result':0,'detach_refuse_result':1,'detach_result':0}.items():
        require(word('owner_terminal_v3_'+name)==value,'Original teardown physical result differs')
    rows=[]; contexts=[]
    for suffix in ('before','refused','stopped'):
        row=list(struct.unpack('<26Q',get('owner_terminal_v3_context_'+suffix,208)))
        contexts.append(third.irq_context(row,expected,suffix=='stopped'));rows.append(row)
        require(word('owner_terminal_v3_divisor_'+suffix)==3 and word('owner_terminal_v3_irq_epoch_'+suffix)==3,
                'Original quiesce changed divisor or held epoch')
    require(rows[0][1:7]+rows[0][8:]==rows[1][1:7]+rows[1][8:] and 0<rows[1][7]<=rows[0][7],
            'Wrong-count original quiesce changed stable device state')
    routes=third.route_tables(*(get('owner_terminal_v3_idt_'+x,4096) for x in ('before','refused','detached')),s)
    for suffix in ('before','refused','detached'):
        require(word('owner_terminal_v3_route_epoch_'+suffix)==3 and word('owner_terminal_v3_dispatch_'+suffix)==
            s['owner_terminal_failure' if suffix=='detached' else 'irq_dispatch'],'Original detachment state differs')
    require(get('owner_terminal_v3_idt_detached',4096)==get('idt',4096),'Final detached route table differs')
    for name,value in {'scratch_guard_lo':0x123456780badcafe,'scratch_guard_hi':0x87654321c001d00d,
        'scratch_padding':0,'alias_result':1,'idtr_bad_result':1}.items():
        require(word('owner_terminal_v4_'+name)==value,'Original IDTR guard/control differs')
    for case in ('alias','idtr_bad','callback','healthy'):
        fourth.descriptor(get('owner_terminal_v4_snapshot_'+case,16),s['idt'],4094 if case=='idtr_bad' else 4095,
                          unchanged_zero=case=='alias')
        require(word('owner_terminal_v4_epoch_'+case)==3 and word('owner_terminal_v4_dispatch_'+case)==
            s['owner_terminal_failure' if case=='healthy' else 'irq_dispatch'],'Original SIDT phase changed roots')
    fourth.descriptor(get('owner_terminal_v4_idtr_scratch',16),s['idt'],4095)
    require(get('owner_terminal_v4_routes_before',4096)==get('owner_terminal_v4_routes_after',4096)==
            get('owner_terminal_v3_idt_before',4096),'Original refused SIDT call changed route table')
    return dict(source_quiesce_contexts=contexts, original_route_tables=routes,
        complete_irq_iret_handoff=True, original_sidt_controls=True)


def verify_provider(record, source, compiler, folder, renames, tools, expected_object_sha=None):
    folder=Path(folder)
    require(set(record)=={'object','compilations','symbol_renames','alias_command','source_sha256','native_source_bytes'} and
        record['symbol_renames']==renames and record['source_sha256']==sha(source) and record['native_source_bytes']==len(source) and
        record['object']['path']==str(folder/'provider.o') and len(record['compilations'])==2,'Native provider role changed')
    original=v5.MODULES['test_x86_owner_current_frame_qemu']
    for index,row in enumerate(record['compilations'],1):
        place=folder/('repeat-'+str(index))
        require(set(row)=={'command','input','actual_process_started','cwd','env','returncode','object','stderr'} and
            row['command']==[str(compiler)] and row['cwd']==str(place) and row['env']=={'PATH':'','LC_ALL':'C'} and
            row['actual_process_started'] is True and type(row['returncode']) is int and row['returncode']==0 and
            row['input']['path']==str(place/'input.hepta') and row['object']['path']==str(place/'object.o') and
            row['stderr']['path']==str(place/'stderr') and read(row['input'])==source and not read(row['stderr']) and
            json.loads((place/'compile.json').read_bytes())==row,'Native compilation input/attempt assignment changed')
        obj=read(row['object']);original.native_object(obj)
        if expected_object_sha:require(sha(obj)==expected_object_sha,'Qualified complete native object changed')
    first=read(record['compilations'][0]['object'])
    require(first==read(record['compilations'][1]['object']),'Repeated provider objects differ')
    original.alias_relation(first,read(record['object']),renames)
    require((folder/'renames.txt').read_text()==''.join(k+' '+v+'\n' for k,v in sorted(renames.items())),'Symbol mapping changed')
    command=[tools['objcopy']['path']]
    if renames:command+=['--redefine-syms='+str(folder/'renames.txt')]
    command += [record['compilations'][0]['object']['path'],str(folder/'provider.o')]
    verify_build_command(record['alias_command'],command,folder,'alias')
    return record['compilations']


def verify_build_command(record, command, folder, name):
    require(set(record)=={'command','cwd','returncode','stdout','stderr'} and
        record['command']==[str(x) for x in command] and record['cwd']==str(folder) and
        type(record['returncode']) is int and record['returncode']==0 and
        record['stdout']['path']==str(Path(folder)/(name+'.stdout')) and
        record['stderr']['path']==str(Path(folder)/(name+'.stderr')) and
        not read(record['stdout']) and not read(record['stderr']) and
        json.loads((Path(folder)/(name+'.json')).read_bytes())==record,'Build command provenance changed')


def replay_image(built, repository, tools, temporary):
    """Reassemble, relink, and reconvert with retained absolute tool paths."""
    temporary=Path(temporary);temporary.mkdir()
    original=v5.MODULES['test_x86_owner_current_frame_qemu'];old=Path(built['fixture']['path']).parent
    fixture=temporary/'observer.S';fixture.write_bytes(read(built['fixture']))
    observer,guest,image=(temporary/name for name in ('observer.o','guest.elf','guest32.elf'))
    originals=[
        [tools['cc']['path'],'-m64','-c','-nostdlib','-fno-pie',old/'observer.S','-o',old/'observer.o'],
        [tools['ld']['path'],'-nostdlib','-z','noexecstack','-z','max-page-size=0x1000','-T',
         Path(repository)/original.LINKER,'-o',old/'guest.elf',old/'observer.o',
         *[built['providers'][k]['object']['path'] for k in ('schedule','restore','irq','owner')]],
        [tools['objcopy']['path'],'-O','elf32-i386',old/'guest.elf',old/'guest32.elf']]
    require(len(built['commands'])==3,'Image build command inventory changed')
    for name,record,command in zip(('assemble','link','elf32'),built['commands'],originals,strict=True):
        verify_build_command(record,command,old,name)
        old_paths={str(old/n) for n in ('observer.S','observer.o','guest.elf','guest32.elf')}
        rerun=[str(temporary/Path(x).name) if str(x) in old_paths else str(x) for x in command]
        result=subprocess.run(rerun,capture_output=True,timeout=120,cwd=temporary,env=dict(os.environ,LC_ALL='C'))
        require(result.returncode==0 and not result.stdout and not result.stderr,'Retained image reproduction failed: '+name)
    require(observer.read_bytes()==read(built['observer']) and guest.read_bytes()==read(built['guest']) and
        image.read_bytes()==read(built['image']),'Reproduced complete observer/image bytes differ')
    return dict(assembler_executions=1,linker_executions=1,converter_executions=1,hia_compiler_executions=0,guest_executions=0)
