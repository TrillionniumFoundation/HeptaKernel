#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compile, admit, link and bind the complete ordinary callback producer graph."""
from __future__ import annotations
import argparse
import ast
import hashlib
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Callback producer checks require assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import author_default_task_callback_producer_tls_v7 as author
import bootstrap_hia_link_disjoint as compiler_profile
import hia_tls_prelink as prelink
import check_disk_init_boot_stack as stack
from hia_link_views_support import abi_records

SCHEMA = 'heptakernel.default-task-callback-producer-tls-v7-native.v1'
SOURCES = ('src/task_terminal_wait.hepta', 'src/task_wait4_plan.hepta',
           'src/default_task_tls_authority_pit_v3.hepta',
           'src/default_task_callback_route_tls_v6.hepta',
           'src/default_task_callback_producer_tls_v7.hepta')
sha = lambda raw: hashlib.sha256(raw).hexdigest()


def identity(path):
    path = Path(path).resolve(); raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=sha(raw))


def source_paths():
    pending = [Path(__file__), Path(author.__file__), Path(compiler_profile.__file__),
               Path(prelink.__file__), Path(stack.__file__),
               ROOT / 'tests/default_task_callback_producer_tls_v7_oracle.py',
               ROOT / 'tests/default_task_callback_producer_tls_v7_cases.py',
               ROOT / 'tests/test_default_task_callback_producer_tls_v7_host.py']
    found = set()
    while pending:
        path = pending.pop().resolve()
        if path in found: continue
        found.add(path)
        for node in ast.walk(ast.parse(path.read_bytes())):
            names = [item.name for item in node.names] if isinstance(node, ast.Import) else (
                [node.module] if isinstance(node, ast.ImportFrom) and node.module else [])
            for name in names:
                tail = Path(*name.split('.')).with_suffix('.py')
                for candidate in (ROOT / tail, ROOT / 'tools' / tail, ROOT / 'tests' / tail):
                    if candidate.is_file(): pending.append(candidate)
    found.update(ROOT / name for name in SOURCES)
    found.update((author.ABI, ROOT / 'src/disk_init_usercopy_nonblock_v1.hepta', prelink.SOURCE, prelink.LOCK,
                  ROOT / 'compatibility/disk-init-boot-stack-abi.json',
                  ROOT / 'tools/default_task_callback_producer_tls_v7.mk'))
    found.update(ROOT.glob('compatibility/*toolchain-lock.json'))
    # validate_compiler rereads these path-valued report inputs without importing
    # them. An import-only scan would omit nine original validator dependencies.
    found.update(compiler_profile.input_paths())
    return sorted(found)


def source_binding():
    raw, contract = author.compose()
    assert author.SOURCE.read_bytes() == raw
    assert author.ABI.read_bytes() == (json.dumps(contract, sort_keys=True, indent=2) + '\n').encode()
    return dict(source=identity(author.SOURCE), abi=identity(author.ABI), contract=contract)


def inspect_object(path):
    path = Path(path); raw = path.read_bytes(); parsed = prelink.elf(raw)
    assert struct.unpack_from('<HHI', raw, 16) == (1, 62, 1)
    records = abi_records(path)
    assert all(row['contract'] == 1 and row['register_words'] <= 6 for row in records)
    assert all(name == '.rela.text' or not section['size'] for name, section in parsed['sections'].items()
               if section['type'] in (4, 9))
    undefined = {row['name'] for row in parsed['records'] if row['name'] and row['section'] == 0}
    assert undefined == {row['name'] for row in records if row['kind'] == 1}
    return dict(identity=identity(path), abi=records,
                text_bytes=parsed['sections']['.text']['size'],
                text_sha256=sha(parsed['sections']['.text']['data']),
                external_calls=parsed['sections']['.rela.text']['size'] // 24)


def bind_text(raws, library):
    final = prelink.elf(Path(library).read_bytes())
    assert struct.unpack_from('<HHI', Path(library).read_bytes(), 16) == (3, 62, 1)
    assert not any(r['size'] for r in final['sections'].values() if r['type'] in (4, 9))
    assert not any(r['name'] and r['section'] == 0 for r in final['records'])
    linked = final['sections']['.text']; metadata = b''; spans = []; bindings = []
    exports = set()
    for raw in raws:
        obj = prelink.elf(raw); original = obj['sections']['.text']['data']
        names = {n: r for n, r in obj['symbols'].items() if r['info'] == 18 and r['section'] == 1}
        assert names and not exports.intersection(names); exports.update(names)
        bases = {final['symbols'][n]['value'] - r['value'] for n, r in names.items()}
        assert len(bases) == 1; base = bases.pop(); expected = bytearray(original); calls = []
        for at, info, addend in struct.iter_unpack('<QQq', obj['sections']['.rela.text']['data']):
            assert info & 0xffffffff == 4 and addend == -4
            target = obj['records'][info >> 32]['name']; address = final['symbols'][target]['value']
            offset = address - 4 - base - at
            assert expected[at - 1] == 0xe8 and expected[at:at + 4] == bytes(4)
            assert -(1 << 31) <= offset < 1 << 31
            struct.pack_into('<i', expected, at, offset)
            calls.append(dict(offset=at, target=target, address=address))
        at = base - linked['address']
        assert at >= 0 and linked['data'][at:at + len(expected)] == expected
        for n, row in names.items():
            actual = final['symbols'][n]
            assert (actual['info'], actual['section'], actual['size']) == (18, linked['index'], row['size'])
        spans.append((at, at + len(expected)))
        metadata += obj['sections']['.hia.abi']['data']
        bindings.append(dict(object_sha256=sha(raw), text_base=base, text_bytes=len(expected),
            original_text_sha256=sha(original), linked_text_sha256=sha(expected), relocations=calls))
    spans.sort()
    assert all(a[1] <= b[0] for a, b in zip(spans, spans[1:]))
    assert metadata == final['sections']['.hia.abi']['data']
    assert {n for n, r in final['symbols'].items() if r['info'] == 18} == exports
    return dict(objects=bindings, metadata_sha256=sha(metadata), complete_text_sha256=sha(linked['data']),
                exports=sorted(exports), object_order_bound=True, only_declared_rel32_changed=True)


def measure_stack(path):
    parsed = prelink.elf(Path(path).read_bytes()); body = parsed['sections']['.text']
    decoder = Path(shutil.which('objdump')).resolve()
    instructions = stack.decode(body['data'], body['address'], decoder)
    symbols = {n: r['value'] for n, r in parsed['symbols'].items()}
    policy = stack.load_policy()
    assert (policy['minimum_capacity_multiple'], policy['additional_reserve_bytes']) == (3, 4096)
    result = {}
    for name in author.EXPORTS:
        analyzer = stack.Analyzer(instructions, [(body['address'], body['address'] + body['size'])], symbols, -1, 65536)
        observed = analyzer.function(symbols[name])
        assert observed['return_sites'] > 0 and not analyzer.handoff_sites
        required = 3 * (observed['bytes'] + 8) + 4096
        assert required <= 65536, (name, required)
        result[name] = dict(measured_bytes=observed['bytes'], required_bytes=required, chain=observed['chain'])
    return dict(exports=result, capacity_bytes=65536, decoder=identity(decoder), ordinary_graph_only=True)


def build(output, core_compiler, disjoint_compiler_dir):
    output = Path(output).resolve(); output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status='FAIL', output=str(output), subject_calls=0,
                  privileged_calls=0, full_bridge_executions=0, guest_executions=0,
                  default_runtime_connected=False, full_linux_acceptance='HOLD')
    try:
        binding = source_binding()
        qualification = compiler_profile.validate_compiler(disjoint_compiler_dir)
        compiler = Path(disjoint_compiler_dir).resolve() / 'compiler-rebuilt-2'
        core = Path(core_compiler).resolve()
        assert sha(core.read_bytes()) == json.loads((ROOT / 'compatibility/hia-toolchain-lock.json').read_bytes())['compiler_sha256']
        sources = {str(p.relative_to(ROOT)): identity(p) for p in source_paths()}
        for name in sources:
            target = output / 'inputs' / name; target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes((ROOT / name).read_bytes())
        objects_dir = output / 'objects'; objects_dir.mkdir(); objects = []
        for name in SOURCES:
            source = (ROOT / name).read_bytes(); target = objects_dir / (Path(name).stem + '.o')
            target.with_suffix('.hepta').write_bytes(source); results = []
            for index in range(2):
                r = subprocess.run([str(compiler)], input=source, env={'PATH': ''}, capture_output=True, timeout=60)
                target.with_suffix(f'.compile-{index}.stdout').write_bytes(r.stdout)
                target.with_suffix(f'.compile-{index}.stderr').write_bytes(r.stderr)
                assert r.returncode == 0 and not r.stderr and r.stdout[:4] == b'\x7fELF', (name, r.returncode, r.stderr)
                results.append(r.stdout)
            assert results[0] == results[1]; target.write_bytes(results[0])
            objects.append(dict(source=name, source_sha256=sha(source), **inspect_object(target)))
        library = output / 'callback-producer-tls-v7.so'
        paths = [row['identity']['path'] for row in objects]
        with prelink.admitted_objects(output / 'admission', paths,
                [row['identity']['sha256'] for row in objects], core) as admitted:
            command = [shutil.which('ld'), '-shared', '-Bsymbolic', '--no-undefined', '-z', 'noexecstack',
                       '-o', str(library), *map(str, admitted['paths'])]
            r = subprocess.run(command, pass_fds=admitted['descriptors'], capture_output=True, timeout=60)
            (output / 'link.stdout').write_bytes(r.stdout); (output / 'link.stderr').write_bytes(r.stderr)
            (output / 'link-command.json').write_text(json.dumps(command) + '\n')
            assert r.returncode == 0 and not r.stderr, r.stderr
            linked = bind_text(admitted['payloads'], library)
            gate, inventory = admitted['gate'], admitted['inventory']
        stack_report = measure_stack(library)
        report.update(status='COMPILED', source_binding=binding, source_inputs=sources,
            compiler_qualification=qualification, compiler=identity(compiler), core_compiler=identity(core),
            objects=objects, library=identity(library), gate=gate, inventory=inventory,
            text_binding=linked, stack=stack_report, subject_compiler_invocations=10, gate_compiler_invocations=1,
            native_admission_calls=1, original_provider_objects_newly_compiled=True,
            artifacts={str(p.relative_to(output)): identity(p) for p in sorted(output.rglob('*')) if p.is_file()})
        verify(report)
    except BaseException as error:
        report.update(status='FAIL', error=repr(error)); raise
    finally:
        (output / 'report.json').write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
    return report


def verify(report):
    assert report['schema'] == SCHEMA and report['status'] == 'COMPILED'
    assert report['source_binding'] == source_binding()
    assert set(report['source_inputs']) == {str(p.relative_to(ROOT)) for p in source_paths()}
    output = Path(report['output'])
    for name, row in report['source_inputs'].items():
        assert identity(ROOT / name) == row
        assert (output / 'inputs' / name).read_bytes() == (ROOT / name).read_bytes()
    assert identity(report['compiler']['path']) == report['compiler']
    assert identity(report['core_compiler']['path']) == report['core_compiler']
    assert identity(report['library']['path']) == report['library']
    assert compiler_profile.validate_compiler(Path(report['compiler']['path']).parent) == report['compiler_qualification']
    assert [row['source'] for row in report['objects']] == list(SOURCES)
    raws = []
    for row in report['objects']:
        path = Path(row['identity']['path']); raw = path.read_bytes(); raws.append(raw)
        assert {k: row[k] for k in inspect_object(path)} == inspect_object(path)
        assert path.with_suffix('.hepta').read_bytes() == (ROOT / row['source']).read_bytes()
        assert row['source_sha256'] == sha(path.with_suffix('.hepta').read_bytes())
        for index in range(2):
            assert path.with_suffix(f'.compile-{index}.stdout').read_bytes() == raw
            assert path.with_suffix(f'.compile-{index}.stderr').read_bytes() == b''
    assert prelink.bundle(raws) == (output / 'admission/objects.bundle').read_bytes()
    inventory = prelink.inspect_order(raws, (output / 'admission/gate-output.bin').read_bytes())
    assert inventory == report['inventory']
    lock = json.loads(prelink.LOCK.read_bytes())
    gate_raw = (output / 'admission/gate.o').read_bytes()
    gate_text = prelink.elf(gate_raw)['sections']['.text']['data']
    assert (output / 'admission/gate.hepta').read_bytes() == prelink.SOURCE.read_bytes()
    assert (output / 'admission/gate.stdout').read_bytes() == gate_raw
    assert (output / 'admission/gate.stderr').read_bytes() == b''
    assert prelink.elf((output / 'admission/gate.so').read_bytes())['sections']['.text']['data'] == gate_text
    assert (sha(gate_raw), sha(gate_text), report['core_compiler']['sha256']) == (
        lock['object_sha256'], lock['text_sha256'], lock['compiler_sha256'])
    assert report['gate'] == dict(source_sha256=sha(prelink.SOURCE.read_bytes()),
        object_sha256=sha(gate_raw), loaded_complete_text_sha256=sha(gate_text),
        loaded_complete_text_unchanged=True, compiler_sha256=report['core_compiler']['sha256'],
        undefined_symbols=[], lock_sha256=sha(prelink.LOCK.read_bytes()))
    assert bind_text([raws[i] for i in inventory['order']], report['library']['path']) == report['text_binding']
    assert measure_stack(report['library']['path']) == report['stack']
    assert set(report['artifacts']) == {str(p.relative_to(output)) for p in output.rglob('*')
                                       if p.is_file() and p.name != 'report.json'}
    for name, row in report['artifacts'].items(): assert identity(output / name) == row
    assert (report['subject_compiler_invocations'], report['gate_compiler_invocations'], report['native_admission_calls']) == (10, 1, 1)
    assert report['subject_calls'] == report['privileged_calls'] == report['guest_executions'] == report['full_bridge_executions'] == 0
    assert report['default_runtime_connected'] is False and report['full_linux_acceptance'] == 'HOLD'
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--core-compiler', type=Path); parser.add_argument('--disjoint-compiler-dir', type=Path)
    parser.add_argument('--output', type=Path); parser.add_argument('--verify', type=Path)
    args = parser.parse_args()
    if args.verify: report = verify(json.loads(args.verify.read_bytes()))
    else:
        assert args.output and args.core_compiler and args.disjoint_compiler_dir
        report = build(args.output, args.core_compiler, args.disjoint_compiler_dir)
    print(json.dumps(dict(status=report['status'], objects=len(report['objects']),
                         stack=report['stack']['exports'], subject_calls=0), sort_keys=True))


if __name__ == '__main__': main()
