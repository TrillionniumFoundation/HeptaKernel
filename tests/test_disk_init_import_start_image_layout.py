#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check import-start layout with real ELF files and unexecuted symbol stubs.

The stubs only allow final addresses and assembly boundaries to be inspected.
This fixture performs no HIA compilation, native-object admission, stack proof,
host subject entry or guest execution.
"""
from __future__ import annotations

import argparse
import copy
import json
from pathlib import Path
import re
import struct
import subprocess
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Import-start layout checks require assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]
import build_disk_init_import_start_runtime as runtime
import disk_init_import_start_transport_binding as owner

RETAINED_BOUNDARIES = (
    'fault_publish_binding', 'exit_publish_binding', 'callback_observe_binding',
    'callback_finish_binding', 'exec_start_binding', 'paging_binding', 'paging_start_binding',
    'pic_binding', 'stop_report_binding', 'activation_start_binding', 'paging_activate_binding',
    'descriptor_start_binding', 'device_prepare_binding', 'boot_observe_binding', 'boot_policy_binding',
    'stack_binding', 'context_start_binding', 'pages_start_binding', 'pages_start_alias_binding',
    'timer_binding', 'memory_admit_binding', 'memory_start_binding', 'pmm_binding',
    'user_memory_claim_binding', 'loader_alias_retire_binding', 'anonymous_binding', 'anon_start_binding')


def command(output, name, arguments):
    completed = subprocess.run(list(map(str, arguments)), capture_output=True)
    (output / (name + '.stdout')).write_bytes(completed.stdout)
    (output / (name + '.stderr')).write_bytes(completed.stderr)
    assert completed.returncode == 0, (arguments, completed.returncode, completed.stderr.decode(errors='replace'))
    return completed.stdout


def build_fixture(output, name, source):
    assembly = output / (name + '.o')
    command(output, name + '-assemble', ['cc', '-m64', '-c', '-nostdlib', '-fno-pie', source, '-o', assembly])
    undefined = command(output, name + '-undefined', ['nm', '-u', assembly]).decode()
    names = {line.split()[-1] for line in undefined.splitlines()} - {'__kernel_start', '__kernel_end'}
    if name == 'candidate':
        # The actual HIA graph retains these providers, although assembly no
        # longer calls them directly. These definitions are not native objects.
        names |= {runtime.native.PREPARE, runtime.native.IMPORT}
    assert all(re.fullmatch(r'[A-Za-z_][A-Za-z_0-9]*', value) for value in names)
    stub_source = '.section .text\n' + ''.join(
        f'.global {value}\n.type {value},@function\n{value}:\n ret\n.size {value},.-{value}\n'
        for value in sorted(names)) + '.section .note.GNU-stack,"",@progbits\n'
    stub = output / (name + '-unexecuted-layout-stubs.S')
    stub.write_text(stub_source)
    stub_object = output / (name + '-unexecuted-layout-stubs.o')
    command(output, name + '-assemble-stubs', ['cc', '-m64', '-c', '-nostdlib', '-fno-pie', stub, '-o', stub_object])
    linked, converted = output / (name + '.elf'), output / (name + '.elf32')
    command(output, name + '-link', ['ld', '-nostdlib', '-T', runtime.LINKER, assembly, stub_object, '-o', linked])
    command(output, name + '-convert', ['objcopy', '-O', 'elf32-i386', linked, converted])
    return assembly, (linked, converted), runtime.retained.physical_binding(linked)


def changed_load(path, image, index, field, value, output):
    raw = bytearray(path.read_bytes())
    if image['bits'] == 64:
        first, stride = struct.unpack_from('<Q', raw, 32)[0], struct.unpack_from('<H', raw, 54)[0]
        offset, encoding = {'address': (16, '<Q'), 'physical': (24, '<Q'), 'flags': (4, '<I')}[field]
        assert stride == 56
    else:
        assert image['bits'] == 32
        first, stride = struct.unpack_from('<I', raw, 28)[0], struct.unpack_from('<H', raw, 42)[0]
        offset, encoding = {'address': (8, '<I'), 'physical': (12, '<I'), 'flags': (24, '<I')}[field]
        assert stride == 32
    at = first + index * stride + offset
    assert struct.unpack_from(encoding, raw, at)[0] == image['segments'][index][field]
    struct.pack_into(encoding, raw, at, value)
    target = output / (str(image['bits']) + '-changed-' + field + '.elf')
    target.write_bytes(raw)
    return target


def run(output):
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    source = runtime.source_contract()
    assert runtime.layout.derive(runtime.retained.BOOT.read_bytes()) == runtime.BOOT.read_bytes()
    old_object, old_images, old_physical = build_fixture(output, 'original', runtime.retained.BOOT)
    new_object, new_images, physical = build_fixture(output, 'candidate', runtime.BOOT)
    storage = runtime.layout.bind_storage_objects(old_object.read_bytes(), new_object.read_bytes())
    symbols = physical['symbols']
    views = owner.physical_views(symbols, physical['allocated_load_segments'], physical['resident_roots'],
        new_images[0], converted_image=new_images[1], original_images=old_images,
        original_resident_roots=old_physical['resident_roots'])
    assert views['full_runtime_address_comparison_available']
    removed = {stem + suffix for stem in ('import_prepare', 'import')
               for suffix in ('_arguments_site', '_call_site', '_call_return', '_guard_return')}
    assert removed <= set(old_physical['symbols']) and not removed & set(symbols)
    current_import = runtime.import_start_binding(*new_images, symbols)
    progress = runtime.boot_progress_binding(*new_images, symbols)
    assert progress['retained_phase4_binding'] == current_import
    boundaries = []
    for name in RETAINED_BOUNDARIES:
        getattr(runtime, name)(*new_images, symbols)
        boundaries.append(name)
    assert len(boundaries) == 27
    controls = []

    def reject(name, operation):
        try:
            operation()
        except (AssertionError, KeyError, ValueError) as error:
            controls.append(dict(name=name, result='REJECT', exception=type(error).__name__))
        else:
            raise AssertionError(('invalid layout accepted', name))

    start, end = symbols['import_start_control'], symbols['import_start_control_end']
    for path in new_images:
        image = owner.elf(path.read_bytes())
        assert all('address' in row and 'virtual' not in row for row in image['segments'])
        matched = owner._owner(image, start, end, 6)
        index = image['segments'].index(matched)
        assert matched['address'] == matched['physical']
        for field, value in (('address', matched['address'] + 4096),
                             ('physical', matched['physical'] + 4096), ('flags', 5)):
            changed = changed_load(path, image, index, field, value, output)
            reject(str(image['bits']) + '-load-' + field,
                lambda changed=changed: owner._owner(owner.elf(changed.read_bytes()), start, end, 6))
        last = matched['physical'] + matched['memory_bytes']
        reject(str(image['bits']) + '-cross-load-end',
            lambda image=image, last=last: owner._owner(image, last - 1, last + 1, 6))
    changed_loads = copy.deepcopy(physical['allocated_load_segments'])
    changed_loads[0]['address'] += 4096
    reject('supplied-load-address-differs-from-real-elf', lambda: owner.physical_views(
        symbols, changed_loads, physical['resident_roots'], new_images[0], converted_image=new_images[1],
        original_images=old_images, original_resident_roots=old_physical['resident_roots']))
    reject('historical-import-labels-absent-from-current-image',
        lambda: runtime.retained.import_prepare_binding(*new_images, symbols))
    assert len(controls) == 10
    report = dict(schema='heptakernel.import-start-elf-layout-regression.v1',
        status='PASS_UNEXECUTED_ELF_LAYOUT', source_contract=source,
        sources=[owner.identity(Path(__file__).resolve()), owner.identity(Path(owner.__file__).resolve())],
        actual_elf_bits=[64, 32], storage_binding=storage, physical_views=views,
        retained_boundary_bindings=boundaries, current_import_binding=current_import,
        current_progress_binding=progress, rejected_controls=controls,
        assembly_fixture_compilations=4, linked_layout_images=4,
        native_compilations=0, native_object_admissions=0, native_object_binding_performed=False,
        whole_runtime_stack_proofs_performed=False, stubs_executed=False,
        native_entries=0, guest_executions=0, runtime_qualified=False)
    (output / 'report.json').write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    result = run(parser.parse_args().output)
    print(json.dumps(dict(status=result['status'], elf_bits=result['actual_elf_bits'],
        retained_boundary_bindings=len(result['retained_boundary_bindings']),
        rejected_controls=len(result['rejected_controls']), native_entries=0, guest_executions=0)))


if __name__ == '__main__':
    main()
