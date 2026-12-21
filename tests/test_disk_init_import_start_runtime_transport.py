#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise final-load import-start binding with an unexecuted link fixture.

The fixture uses actual candidate bootstrap bytes and deliberately inert symbol
providers. It tests the observer, not the complete 102-object native runtime.
"""
from __future__ import annotations

import argparse
import copy
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Import-start transport tests require assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import disk_init_import_start_runtime_binding as binding


def physical_fixture(parsed):
    symbols = {name: row['value'] for name, row in parsed['symbols'].items()}
    roots = []
    for name, size, kind in (('exec_fetch_context', 512, 'mutable'),
                              ('import_request', 107, 'readonly'),
                              ('system_context', 122880, 'system-context')):
        first = symbols[name]
        roots.append(dict(name=name, start=first, end=first + size, bytes=size, kind=kind))
    for name, size in binding.STACKS:
        first = symbols[name + '_stack']
        roots.append(dict(name=name + '_stack', start=first, end=first + size, bytes=size, kind='stack'))
    return dict(symbols=symbols, allocated_load_segments=binding.final_loads(parsed), resident_roots=roots)


def refusal_controls(candidate, parsed, original_raw):
    """Mutate decoded copies only; never create or execute a changed image."""
    controls = []
    def reject(name, mutate, *, only_physical=False):
        changed, raw, subject = copy.deepcopy(parsed), bytearray(original_raw), copy.deepcopy(candidate)
        physical = physical_fixture(changed)
        mutate(changed, raw, subject, physical)
        try:
            if only_physical:
                binding.physical_views(physical['symbols'], physical['allocated_load_segments'], physical['resident_roots'])
            else:
                binding.final_bootstrap(subject, changed, bytes(raw))
                binding.transport(changed, bytes(raw))
        except AssertionError as error:
            controls.append(dict(name=name, status='REJECT', reason=str(error), executed=False))
        else:
            raise AssertionError(('decoded image control accepted', name))

    def byte(parsed, raw, address):
        sections = [row for row in parsed['sections'].values() if row['type'] != 8 and row['flags'] & 2
                    and row['address'] <= address < row['address'] + row['size']]
        assert len(sections) == 1
        section = sections[0]
        offset = address - section['address']
        payload = bytearray(section['data'])
        payload[offset] ^= 1
        section['data'] = bytes(payload)
        raw[section['offset'] + offset] ^= 1

    symbols = {name: row['value'] for name, row in parsed['symbols'].items()}
    for name, address in (
        ('request-copy-content', symbols['import_start_request'] + 1),
        ('canonical-request-content', symbols['import_request'] + 1),
        ('runtime-byte-outside-copy', symbols['exec_fetch_context'] + 8),
        ('sixth-argument-state-length', symbols['import_start_arguments_site'] + 31),
        ('control-authority-length', symbols['import_start_arguments_site'] + 18),
        ('coordinator-full64-guard', symbols['import_start_call_return']),
        ('snapshot-full64-guard', symbols['snapshot_call_return']),
        ('coordinator-call-target', symbols['import_start_call_site'] + 1),
        ('nonlocal-original-code-byte', symbols['long64'] + 1),
        ('resident-relocated-descriptor-pointer', symbols['gdt_ptr'] + 2),
    ):
        reject(name, lambda p, r, s, f, address=address: byte(p, r, address))
    reject('resident-symbol-offset', lambda p, r, s, f:
           p['symbols']['state'].__setitem__('value', p['symbols']['state']['value'] + 8))
    reject('writable-load-permission', lambda p, r, s, f:
           next(row for row in p['segments'] if row['type'] == 1 and row['flags'] == 6).__setitem__('flags', 4))
    reject('physical-virtual-load-disagreement', lambda p, r, s, f:
           next(row for row in p['segments'] if row['type'] == 1 and row['flags'] == 6).__setitem__('physical', 0x401000))
    reject('copy-overlaps-other-resident-root', lambda p, r, s, f:
           f['resident_roots'].append(dict(name='unexpected-owner', start=symbols['import_start_request'],
               end=symbols['import_start_request'] + 8, bytes=8, kind='mutable')), only_physical=True)
    reject('control-copy-not-file-initialized', lambda p, r, s, f:
           next(row for row in f['allocated_load_segments'] if row['flags'] == 6).__setitem__('file_bytes',
               symbols['import_start_request_end'] - 0x400000 - 1), only_physical=True)
    assert len(controls) == 15
    return controls


def run(output, bootstrap_report=None):
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema='heptakernel.disk-init-import-start-loaded-bootstrap-test.v1', status='FAIL',
        controlled_symbol_provider_fixture=True, real_native_objects_linked=0,
        native_inventory_qualified=False, runtime_qualified=False, guest_executions=0,
        native_executions=0, changed_image_executions=0, changed_images_created=0,
        full_linux_acceptance='HOLD')
    try:
        frozen = {path: path.read_bytes() for path in binding.source_paths()}
        for path, raw in frozen.items():
            target = output / 'inputs' / path.relative_to(ROOT)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(raw)
        if bootstrap_report is None:
            binding.assembly.run(output / 'bootstrap')
            bootstrap_report = output / 'bootstrap/report.json'
        bootstrap_report = Path(bootstrap_report).resolve()
        bootstrap, objects = binding.verify_bootstrap(bootstrap_report)
        tools = {name: binding.identity(Path(shutil.which(name)).resolve()) for name in ('as', 'ld', 'objcopy')}
        undefined = sorted({row['name'] for row in objects['candidate']['records']
                            if row['name'] and row['section'] == 0} - {'__kernel_start', '__kernel_end'})
        assert undefined and all(name.startswith('native_') for name in undefined)
        provider_source = '.text\n' + ''.join(
            '.global ' + name + '\n.type ' + name + ',@function\n' + name + ':\n ret\n.size ' + name + ',.-' + name + '\n'
            for name in undefined) + '.section .note.GNU-stack,"",@progbits\n'
        source = output / 'symbol-providers.S'
        source.write_text(provider_source)
        fixture_object = output / 'symbol-providers.o'
        linked, image = output / 'fixture.elf', output / 'fixture32.elf'
        commands = []
        def command(name, values):
            completed = subprocess.run(list(map(str, values)), capture_output=True, timeout=30)
            (output / (name + '.stdout')).write_bytes(completed.stdout)
            (output / (name + '.stderr')).write_bytes(completed.stderr)
            commands.append(dict(command=list(map(str, values)), returncode=completed.returncode,
                stdout=binding.identity(output / (name + '.stdout')), stderr=binding.identity(output / (name + '.stderr'))))
            assert completed.returncode == 0, completed.stderr.decode(errors='replace')
        command('assemble-fixture', [tools['as']['path'], '--64', '-o', fixture_object, source])
        command('link-fixture', [tools['ld']['path'], '-nostdlib', '-z', 'noexecstack', '-z', 'max-page-size=0x1000',
            '-T', binding.LINKER, '-o', linked, bootstrap['objects']['candidate']['path'], fixture_object])
        command('convert-fixture', [tools['objcopy']['path'], '-O', 'elf32-i386', linked, image])
        raw = linked.read_bytes()
        parsed = binding.image_reader.elf(raw)
        physical = physical_fixture(parsed)
        bound = binding.bind(linked, image, bootstrap_report=bootstrap_report, physical=physical)
        assert bound['status'] == 'BOUND' and bound['physical_inventory_supplied'] is True
        assert bound['native_inventory_receipt_consumed'] is False
        controls = refusal_controls(objects['candidate'], parsed, raw)
        for path, value in frozen.items():
            assert path.read_bytes() == value
            assert (output / 'inputs' / path.relative_to(ROOT)).read_bytes() == value
        assert {name: binding.identity(row['path']) for name, row in tools.items()} == tools
        report.update(status='PASS', output=str(output), tools=tools, commands=commands,
            bootstrap_report=binding.identity(bootstrap_report), bootstrap=bootstrap,
            fixture_source=binding.identity(source), fixture_object=binding.identity(fixture_object),
            linked=binding.identity(linked), image=binding.identity(image),
            fixture_physical_inventory=physical, binding=bound, controls=controls,
            rejected_controls=15, decoded_image_controls=15, observed_assembly_call_sites=24,
            complete_bootstrap_relocations_bound=391,
            source_inputs={str(path.relative_to(ROOT)): dict(path=str(path), **binding.content_identity(raw))
                           for path, raw in frozen.items()})
    except BaseException as error:
        report.update(error=repr(error))
        raise
    finally:
        (output / 'report.json').write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
    return report


def verify_saved(report_path):
    report_path = Path(report_path).resolve()
    before = binding.identity(report_path)
    report = json.loads(report_path.read_bytes())
    assert report['schema'] == 'heptakernel.disk-init-import-start-loaded-bootstrap-test.v1'
    assert report['status'] == 'PASS' and report['controlled_symbol_provider_fixture'] is True
    assert report['real_native_objects_linked'] == 0 and report['native_inventory_qualified'] is False
    for field in ('native_executions', 'guest_executions', 'changed_image_executions', 'changed_images_created'):
        assert report[field] == 0
    for name in ('bootstrap_report', 'fixture_source', 'fixture_object', 'linked', 'image'):
        assert binding.identity(report[name]['path']) == report[name]
    assert set(report['source_inputs']) == {str(path.relative_to(ROOT)) for path in binding.source_paths()}
    for name, row in report['source_inputs'].items():
        assert binding.identity(ROOT / name) == row
        assert binding.content_identity((Path(report['output']) / 'inputs' / name).read_bytes()) == {
            key: row[key] for key in ('bytes', 'sha256')}
    assert len(report['commands']) == 3
    for command in report['commands']:
        assert command['returncode'] == 0
        for field in ('stdout', 'stderr'):
            assert binding.identity(command[field]['path']) == command[field]
    bound = binding.bind(report['linked']['path'], report['image']['path'],
        bootstrap_report=report['bootstrap_report']['path'], physical=report['fixture_physical_inventory'])
    assert bound == report['binding']
    _, objects = binding.verify_bootstrap(report['bootstrap_report']['path'])
    raw = Path(report['linked']['path']).read_bytes()
    controls = refusal_controls(objects['candidate'], binding.image_reader.elf(raw), raw)
    assert controls == report['controls'] and len(controls) == report['rejected_controls'] == 15
    assert binding.identity(report_path) == before
    return dict(status='PASS', report=before, rejected_controls=15, additional_assemblies=0,
                additional_links=0, native_executions=0, guest_executions=0, runtime_qualified=False)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--bootstrap-report', type=Path)
    parser.add_argument('--verify-only', type=Path)
    args = parser.parse_args()
    if args.verify_only is not None:
        assert args.output is args.bootstrap_report is None
        result = verify_saved(args.verify_only)
    else:
        assert args.output is not None
        result = run(args.output, args.bootstrap_report)
    print(json.dumps({key: result[key] for key in ('status', 'rejected_controls', 'native_executions',
        'guest_executions', 'runtime_qualified')}, sort_keys=True))
