#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Normal coordinator control flow with explicit data-only TLS provider doubles.

The original privileged providers are never loaded into this host process.
The doubles have separate source/object identities and receive no hardware credit.
"""
from __future__ import annotations

import argparse
import ctypes as C
import gzip
import hashlib
import json
import re
import secrets
import shutil
import struct
import subprocess
import sys
from pathlib import Path

if sys.flags.optimize or not __debug__:
    raise SystemExit('TLS SET host observations require assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import author_disk_init_tls_set as author
import disk_init_tls_set_build_support as native
import test_disk_init_tls_owner as model

MASK, GUARD = model.MASK, 64
SNAPSHOT = (0x1122334455667788, 0x9988776655443322, 16, 16)
ACTIVE_GS = 0xffff800000001000
sha, identity, elf = native.sha, native.identity, native.elf


def fixture_sources():
    """Both test bodies use ordinary memory/integer operations only."""
    original = author.owner.PLANNER.read_bytes()
    assert sha(original) == author.owner.PLANNER_SHA
    bodies = {name.decode(): body for body, name in re.findall(
        rb'^(fn ([A-Za-z0-9_]+)\(.*?^end\n)', original, re.M | re.S)}
    write = bodies['ap_write'].replace(b'ap_write', b'ts_write')
    read = bodies['ap_read'].replace(b'ap_read', b'ts_read')
    t = author.Text()
    t.line('hia-asm.v1 hepta.hia.program.kernel-buf.v1 selfhost_elf')
    t.line('exports(native_x86_tls_snapshot)')
    t.fn('native_x86_tls_snapshot', 'snapshot:mutbuf', effects='privilege,write,trap')
    t.shape((('snapshot', 32),), 'fill(snapshot)')
    t.line('block fill(fs:mutbuf)')
    for index, value in enumerate(SNAPSHOT):
        t.write('fs', index * 8, t.c(value))
    t.ret(t.c(0)); t.result('invalid', -22); t.line('end')
    snapshot = t.bytes() + write

    t = author.Text()
    t.line('hia-asm.v1 hepta.hia.program.kernel-tls.v1 selfhost_elf')
    t.line('exports(native_x86_tls_set_commit)')
    args = 'expected:readbuf,receipt:mutbuf,option:u32,desired:u64'
    t.fn('native_x86_tls_set_commit', args, effects='privilege,atomic,read,write,trap')
    t.shape((('expected', 32), ('receipt', 128)), 'refusal(expected,receipt,option,desired)')
    t.line('block refusal(re:readbuf,rr:mutbuf,ro:u32,rd:u64)')
    t.line('  branch ' + t.eq('rd', 42) + ' stale() wide(re,rr,ro,rd)')
    t.line('block wide(we:readbuf,wr:mutbuf,wo:u32,wd:u64)')
    t.line('  branch ' + t.eq('wd', 43) + ' high_status() produce(we,wr,wo,wd)')
    t.line('block produce(pe:readbuf,pr:mutbuf,po:u32,pd:u64)')
    old = [t.read('pe', index * 8) for index in range(4)]
    option64 = t.value('u64', 'int.cast(po) {"mode":"wrap"}')
    target = t.call('u64', 'double_select', 'po', t.c(0xc0000100), t.c(0xc0000102))
    new_fs = t.call('u64', 'double_select', 'po', 'pd', old[0])
    new_gs = t.call('u64', 'double_select', 'po', old[1], 'pd')
    new_fssel = t.call('u64', 'double_select', 'po', t.c(0), old[2])
    new_gssel = t.call('u64', 'double_select', 'po', old[3], t.c(0))
    version = t.call('u64', 'double_version', 'pd')
    fields = [version, t.c(2), option64, target, 'pd', *old, t.c(ACTIVE_GS),
              new_fs, new_gs, new_fssel, new_gssel, t.c(ACTIVE_GS), t.c(0)]
    for index, value in enumerate(fields):
        t.write('pr', index * 8, value)
    t.ret(t.c(0))
    t.result('invalid', -22); t.result('stale', -116); t.result('high_status', 1 << 32); t.line('end')
    t.fn('double_select', 'option:u32,fs:u64,gs:u64', effects='')
    selected = t.op('bool', 'compare.eq', 'option', t.c(4098, 'u32'))
    t.line('  branch ' + selected + ' fs_case(fs) gs_case(gs)')
    t.line('block fs_case(fv:u64)'); t.ret('fv')
    t.line('block gs_case(gv:u64)'); t.ret('gv'); t.line('end')
    t.fn('double_version', 'desired:u64', effects='')
    t.line('  branch ' + t.eq('desired', 44) + ' mismatched() original()')
    t.result('mismatched', 2); t.result('original', 1); t.line('end')
    terminal = t.bytes() + read + write
    assert all(token not in raw for raw in (snapshot, terminal)
               for token in (b'x86.', b'buffer.address', b'borrow.address', b'import '))
    return dict(snapshot=snapshot, set=terminal)


def compile_double(output, name, source, compiler):
    compiler = Path(compiler).resolve()
    (output / (name + '.hepta')).write_bytes(source)
    results = []
    for generation in range(2):
        result = subprocess.run([str(compiler)], input=source, env={'PATH': ''}, capture_output=True, timeout=120)
        for stream in ('stdout', 'stderr'):
            (output / f'{name}.{generation}.{stream}').write_bytes(getattr(result, stream))
        assert result.returncode == 0 and result.stdout.startswith(b'\x7fELF') and not result.stderr
        results.append(result.stdout)
    assert results[0] == results[1]
    path = output / (name + '.o')
    path.write_bytes(results[0])
    return dict(source=identity(output / (name + '.hepta')), compiler=identity(compiler), object=identity(path))


def bind_shared(raws, library):
    """Independent complete binding for the explicitly ordinary host graph."""
    final = elf(Path(library).read_bytes())
    assert struct.unpack_from('<HHI', Path(library).read_bytes(), 16) == (3, 62, 1)
    section = final['sections']['.text']
    metadata = {name: b'' for name in native.prelink.SECTIONS}
    intervals, result = [], []
    for raw in raws:
        original = elf(raw)
        exports = {name: symbol for name, symbol in original['symbols'].items()
                   if symbol['section'] == 1 and symbol['info'] == 18}
        bases = {final['symbols'][name]['value'] - symbol['value'] for name, symbol in exports.items()}
        assert len(bases) == 1
        base = bases.pop()
        expected = bytearray(original['sections']['.text']['data'])
        for offset, info, addend in struct.iter_unpack('<QQq', original['sections']['.rela.text']['data']):
            assert info & 0xffffffff == 4 and addend == -4
            assert expected[offset - 1] == 0xe8 and expected[offset:offset + 4] == bytes(4)
            name = original['records'][info >> 32]['name']
            target = final['symbols'][name]['value']
            struct.pack_into('<i', expected, offset, target + addend - base - offset)
        start = base - section['address']
        assert start >= 0 and section['data'][start:start + len(expected)] == expected
        intervals.append((base, base + len(expected)))
        for name in metadata:
            if name in original['sections']:
                metadata[name] += original['sections'][name]['data']
        result.append(dict(object_sha256=sha(raw), linked_text_sha256=sha(expected), bytes=len(expected), base=base))
    intervals.sort()
    assert all(left[1] <= right[0] for left, right in zip(intervals, intervals[1:]))
    for name, data in metadata.items():
        assert final['sections'][name]['data'] == data
    assert not any(row['size'] for row in final['sections'].values() if row['type'] in (4, 9))
    assert not any(row['name'] and row['section'] == 0 for row in final['records'])
    decoder = Path(shutil.which('objdump')).resolve()
    instructions = native.stack.decode(section['data'], section['address'], decoder)
    forbidden = {'rdmsr', 'wrmsr', 'swapgs', 'syscall', 'sysret', 'sysretq', 'iret', 'iretq',
                 'cli', 'sti', 'hlt', 'in', 'out', 'invlpg', 'lidt', 'lgdt', 'ltr', 'wrfsbase', 'wrgsbase',
                 'rdfsbase', 'rdgsbase', 'int', 'int3', 'int1', 'vmmcall', 'vmcall'}
    for instruction in instructions.values():
        assert instruction.operation not in forbidden
        assert not re.search(r'\b(?:cs|ds|es|fs|gs|ss|cr[0-9]|dr[0-9])\b', instruction.operands)
    return dict(objects=result, metadata_sha256={name: sha(data) for name, data in metadata.items()},
                entire_text_contains_no_privileged_or_system_transition_instruction=True,
                original_privileged_providers_loaded=False, privileged_provider_calls=0)


def expected_root(operation, before, length):
    if length != 1024:
        return -22 & MASK, before
    result = bytearray(before)
    result[80:112] = model.words(*SNAPSHOT)
    bound = bytes(result[:64])
    if operation == 'initialize':
        status, after = model.prediction('initialize', [bound, bytes(result[80:112]), bytes(result[272:592])],
                                         model.SIZES['initialize'])
        result[272:592] = after[2]
    else:
        request = model.unpack(result[64:80], 2)
        if request[0] & 0xffffffff not in model.OPTIONS:
            status = 1
        else:
            result[112:272] = model.words(*model.plan(*request, SNAPSHOT))
            mat = bytes(result[64:272])
            status, after = model.prediction('begin', [bound, mat, bytes(result[272:592])], model.SIZES['begin'])
            result[272:592] = after[2]
            if status == 0:
                result[40:48] = result[320:328]
                current = bytes(result[:64])
                status, _ = model.prediction('validate', [current, mat, bytes(result[272:592])], model.SIZES['validate'])
                assert status == 0
                desired = request[1]
                returned = (-116 & MASK) if desired == 42 else ((1 << 32) if desired == 43 else 0)
                if returned == 0:
                    fixed = model.replace_word(current, 6, ACTIVE_GS)
                    terminal_receipt = model.receipt(fixed, mat)
                    if desired == 44:
                        terminal_receipt = model.replace_word(terminal_receipt, 0, 2)
                    result[592:720] = terminal_receipt
                result[720:784] = current
                result[784:912] = result[592:720]
                result[912:920] = model.words(returned)
                status, after = model.prediction('complete', [bytes(result[720:920]), mat, bytes(result[272:592])],
                                                 model.SIZES['complete'])
                result[272:592] = after[2]
    result[920:928] = model.words(status)
    return status, bytes(result)


def cases(seed):
    rows = []
    def add(name, operation, data, length=1024, previous=None):
        row = dict(name=name, operation=operation, before=bytes(data), length=length, previous=previous)
        rows.append(row)
        return expected_root(operation, bytes(data), length)
    for index, option in enumerate((0x1001, 0x1002, 0x1003, 0x1004, 0x1005,
                                    0x13579bdf00001002, 0xffffffff00001001)):
        for desired in (0, 1, 42, 43, 44, 4095, 1 << 32, model.LIMIT - 1, model.LIMIT, MASK):
            name = f'case-{index}-{desired}'
            data = bytearray(hashlib.shake_256(seed + name.encode()).digest(1024 + 32))
            data[:64] = model.binding()
            data[64:80] = model.words(option, desired)
            data[272:592] = bytes(320)
            # Valid old APPLIED bytes survive the double's nonzero current returns.
            old_mat = model.material(0x1001, 99, SNAPSHOT)
            data[592:720] = model.receipt(model.binding(1), old_mat)
            status, ready = add(name + '-init', 'initialize', data)
            assert status == 0
            status, final = add(name + '-set', 'set', ready, previous=name + '-init')
            add(name + '-repeat', 'set', final, previous=name + '-set')
    base = bytearray(hashlib.shake_256(seed + b'base').digest(1056))
    base[:64] = model.binding()
    base[64:80] = model.words(0x1002, 0x887766)
    base[272:592] = bytes(320)
    for operation in ('initialize', 'set'):
        for length in (0, 1, 1023, 1025, 1040):
            add(f'shape-{operation}-{length}', operation, base, length)
    for index in (0, 1, 2, 4, 5, 7):
        changed = model.replace_word(base, index, MASK)
        add(f'init-binding-{index}', 'initialize', changed)
    status, ready = expected_root('initialize', bytes(base), 1024)
    assert status == 0
    for index in (1, 2, 3, 4, 5, 6):
        add(f'stale-binding-{index}', 'set', model.replace_word(ready, index, MASK))
    for word in (8, 9, 10, 11):
        owner_word = 272 // 8 + word
        changed = model.replace_word(ready, owner_word, model.unpack(ready, 128)[owner_word] ^ 1)
        add(f'stale-cache-{word}', 'set', changed)
    return rows


def run(native_report, output, snapshot_compiler, set_compiler):
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema='heptakernel.disk-init-tls-set-host.v1', status='FAIL', output=str(output),
                  real_privileged_provider_calls=0, guest_executions=0, runtime_qualified=False,
                  full_linux_acceptance='HOLD')
    try:
        build = json.loads(Path(native_report).read_bytes())
        native.verify(build)
        source_identity = identity(Path(__file__).resolve())
        doubles = {name: compile_double(output, name + '-double', raw, compiler)
                   for (name, raw), compiler in zip(fixture_sources().items(), (snapshot_compiler, set_compiler))}
        objects = [build['objects'][name] for name in ('coordinator', 'owner', 'planner')]
        objects += [doubles[name]['object'] for name in ('snapshot', 'set')]
        library_path = output / 'normal-host.so'
        with native.prelink.admitted_objects(output / 'admission', [row['path'] for row in objects],
                                               [row['sha256'] for row in objects], build['core_compiler']['path']) as admitted:
            command = [shutil.which('ld'), '-shared', '-Bsymbolic', '--no-undefined', '-z', 'noexecstack',
                       '-o', str(library_path), *map(str, admitted['paths'])]
            linked = subprocess.run(command, pass_fds=admitted['descriptors'], capture_output=True, timeout=60)
            (output / 'link.stdout').write_bytes(linked.stdout)
            (output / 'link.stderr').write_bytes(linked.stderr)
            assert linked.returncode == 0, linked.stderr
            binding = bind_shared(admitted['payloads'], library_path)
            gate = admitted['inventory']
        parsed = elf(library_path.read_bytes())
        section = parsed['sections']['.text']
        library = C.CDLL(str(library_path))
        functions = {}
        for operation, name in zip(('initialize', 'set'), author.EXPORTS):
            function = getattr(library, name)
            function.argtypes = [C.c_void_p, C.c_uint64]
            function.restype = C.c_uint64
            functions[operation] = function
        base = C.cast(functions['initialize'], C.c_void_p).value - parsed['symbols'][author.EXPORTS[0]]['value']
        assert C.string_at(base + section['address'], section['size']) == section['data']
        seed = secrets.token_bytes(32)
        (output / 'seed.bin').write_bytes(seed)
        campaign = cases(seed)
        roots = {}
        with gzip.open(output / 'calls.jsonl.gz', 'wt') as traces:
            for case in campaign:
                if case['previous'] is None:
                    root = model.Root(case['before'])
                else:
                    root = roots[case['previous']]
                assert root.owner.raw == model.Root.guarded(case['before'])
                returned = functions[case['operation']](root.pointer, case['length'])
                expected_status, expected = expected_root(case['operation'], case['before'], case['length'])
                row = dict(name=case['name'], operation=case['operation'], length=case['length'], pointer=root.pointer,
                           before=case['before'].hex(), after=root.owner.raw.hex(), result=returned)
                traces.write(json.dumps(row) + '\n')
                assert returned == expected_status, (case['name'], returned, expected_status)
                assert root.owner.raw == model.Root.guarded(expected), case['name']
                roots[case['name']] = root
        assert C.string_at(base + section['address'], section['size']) == section['data']
        with gzip.open(output / 'calls.jsonl.gz', 'rt') as traces:
            for case, actual in zip(campaign, traces, strict=True):
                row = json.loads(actual)
                status, expected = expected_root(case['operation'], case['before'], case['length'])
                assert row['name'] == case['name'] and row['result'] == status
                assert bytes.fromhex(row['before']) == case['before']
                assert bytes.fromhex(row['after']) == model.Root.guarded(expected)
        assert identity(Path(__file__).resolve()) == source_identity
        native.verify(build)
        report.update(status='PASS', test_source=source_identity, original_graph_report=identity(native_report),
                      doubles=doubles, ordinary_host_graph=gate, ordinary_text_binding=binding,
                      library=identity(library_path), calls=len(campaign),
                      initialized_calls=sum(row['operation'] == 'initialize' for row in campaign),
                      set_calls=sum(row['operation'] == 'set' for row in campaign),
                      reused_allocation_calls=sum(row['previous'] is not None for row in campaign),
                      complete_guard_bytes=len(campaign) * 2 * GUARD,
                      complete_backing_bytes=sum(len(row['before']) for row in campaign),
                      loaded_text_reread=True, saved_normal_observations_replayed=True,
                      compile_and_link_files={path.name: identity(path) for path in sorted(output.iterdir()) if path.is_file()})
    except BaseException as error:
        report.update(status='FAIL', error=repr(error))
        raise
    finally:
        native.owner.planner.write_json(output / 'report.json', report)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('native-report', 'snapshot-compiler', 'set-compiler', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    report = run(args.native_report, args.output, args.snapshot_compiler, args.set_compiler)
    print(json.dumps({key: report[key] for key in ('status', 'calls', 'initialized_calls', 'set_calls',
                                                  'complete_guard_bytes', 'complete_backing_bytes',
                                                  'real_privileged_provider_calls')}))


if __name__ == '__main__':
    main()
