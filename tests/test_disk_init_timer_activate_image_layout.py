#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Inspect runtime102 ELF layouts using explicit, never-executed symbol stubs."""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
if sys.flags.optimize or not __debug__:
    raise SystemExit('Timer-activate ELF layout tests require assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import disk_init_timer_activate_layout as layout
import disk_init_timer_activate_transport_binding as owner
import test_disk_init_import_start_image_layout as predecessor_test


def command(output, name, arguments):
    completed = subprocess.run(list(map(str, arguments)), capture_output=True)
    (output / (name + '.stdout')).write_bytes(completed.stdout)
    (output / (name + '.stderr')).write_bytes(completed.stderr)
    assert completed.returncode == 0, (arguments, completed.returncode, completed.stderr.decode(errors='replace'))
    return completed.stdout


def fixture(output, name, source):
    assembly = output / (name + '.o')
    command(output, name + '-assemble', ['cc', '-m64', '-c', '-nostdlib', '-fno-pie', source, '-o', assembly])
    names = {line.split()[-1] for line in command(output, name + '-symbols', ['nm', '-u', assembly]).decode().splitlines()}
    names -= {'__kernel_start', '__kernel_end'}
    names |= {owner.TIMER, 'native_disk_init_import_prepare', 'ext2_vfs_import',
        'native_disk_init_stop_report'}
    assert all(re.fullmatch(r'[A-Za-z_][A-Za-z_0-9]*', name) for name in names)
    stub_source = output / (name + '-unexecuted-layout-stubs.S')
    stub_source.write_text('.section .text\n' + ''.join(
        f'.global {symbol}\n.type {symbol},@function\n{symbol}:\n ret\n.size {symbol},.-{symbol}\n'
        for symbol in sorted(names)) + '.section .note.GNU-stack,"",@progbits\n')
    stub_object = output / (name + '-unexecuted-layout-stubs.o')
    command(output, name + '-stubs', ['cc', '-m64', '-c', '-nostdlib', '-fno-pie', stub_source, '-o', stub_object])
    linked, converted = output / (name + '.elf'), output / (name + '.elf32')
    command(output, name + '-link', ['ld', '-nostdlib', '-T', layout.LINKER, assembly, stub_object, '-o', linked])
    command(output, name + '-convert', ['objcopy', '-O', 'elf32-i386', linked, converted])
    return assembly, (linked, converted), owner.legacy.physical_binding(linked)


def run(output):
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    source = layout.source_contract()
    integration = owner.native.integration_binding()
    old_object, old_images, original = fixture(output, 'original101', layout.predecessor.BOOT)
    new_object, images, physical = fixture(output, 'candidate102', layout.BOOT)
    storage = layout.bind_storage_objects(old_object.read_bytes(), new_object.read_bytes())
    symbols = physical['symbols']
    views = owner.physical_views(*images, symbols, original_images=old_images)
    timer = owner.timer_binding(*images, symbols)
    progress = owner.boot_progress_binding(*images, symbols)
    observation = owner.boot_observe_binding(*images, symbols)
    calls = layout.call_binding(*images, symbols)
    retained = []
    for name in predecessor_test.RETAINED_BOUNDARIES:
        if name in ('boot_observe_binding', 'timer_binding'):
            continue
        getattr(layout.predecessor, name)(*images, symbols)
        retained.append(name)
    assert len(retained) == 25
    assert owner.REMOVED <= set(original['symbols']) and not owner.REMOVED & set(symbols)
    controls = []

    def reject(name, operation):
        try:
            operation()
        except (AssertionError, KeyError, ValueError, struct.error) as error:
            controls.append(dict(name=name, rejected=True, exception=type(error).__name__))
        else:
            raise AssertionError(('invalid timer integration accepted', name))

    for needle, replacement, name in (
        ('movl $16,%esi', 'movl $17,%esi', 'wrong-root-length'),
        ('leaq irq_state(%rip),%rdx', 'leaq irq_state(%rip),%rcx', 'wrong-state-register'),
        ('leaq gs_descriptor(%rip),%rcx', 'leaq gs_descriptor(%rip),%rdx', 'wrong-descriptor-register'),
        ('leaq irq_top(%rip),%r8', 'leaq irq_top(%rip),%r9', 'wrong-stack-register')):
        changed = layout.BOOT.read_bytes().replace(layout.NEW_TIMER.encode(),
            layout.NEW_TIMER.replace(needle, replacement, 1).encode(), 1)
        reject('source-' + name, lambda changed=changed: layout.restore(changed))
    for index, path in enumerate(images):
        parsed = owner.elf(path.read_bytes())
        text = parsed['sections']['.text']
        start = symbols['timer_activate_arguments_site']
        mutations = [('observation-offset', start + 3, '<i', 8),
            ('observation-length', start + 8, '<I', 1),
            ('state-offset', start + 15, '<i', 16),
            ('descriptor-offset', start + 22, '<i', 8),
            ('irq-top-offset', start + 29, '<i', -16),
            ('call-target', symbols['timer_activate_call_site'] + 1, '<i', 1)]
        for name, address, encoding, delta in mutations:
            raw = bytearray(path.read_bytes())
            offset = text['offset'] + address - text['address']
            value = struct.unpack_from(encoding, raw, offset)[0]
            struct.pack_into(encoding, raw, offset, value + delta)
            changed = output / (str(parsed['bits']) + '-' + name + '.elf')
            changed.write_bytes(raw)
            pair = list(images)
            pair[index] = changed
            reject(str(parsed['bits']) + '-' + name,
                lambda pair=pair: owner.timer_binding(*pair, symbols))
        for name, address, value in (
            ('truncate-status-test', symbols['timer_activate_call_return'], 0x90),
            ('invert-status-guard', symbols['timer_activate_call_return'] + 4, 0x84),
            ('invert-setup-guard', symbols['setup_call_return'] + 4, 0x84)):
            raw = bytearray(path.read_bytes())
            raw[text['offset'] + address - text['address']] = value
            changed = output / (str(parsed['bits']) + '-' + name + '.elf')
            changed.write_bytes(raw)
            pair = list(images)
            pair[index] = changed
            reject(str(parsed['bits']) + '-' + name,
                lambda pair=pair: owner.timer_binding(*pair, symbols))
        start, end = symbols['timer_start_state'], symbols['timer_start_state'] + 16
        load = owner.import_transport._owner(parsed, start, end, 6)
        load_index = parsed['segments'].index(load)
        for field, value in (('address', load['address'] + 4096),
                             ('physical', load['physical'] + 4096), ('flags', 5)):
            changed = predecessor_test.changed_load(path, parsed, load_index, field, value, output)
            reject(str(parsed['bits']) + '-load-' + field,
                lambda changed=changed: owner.import_transport._owner(owner.elf(changed.read_bytes()), start, end, 6))
    reject('old-three-call-timer-binder-on-new-image', lambda: owner.legacy.timer_binding(*images, symbols))
    reject('old-five-call-observer-binder-on-new-image', lambda: owner.legacy.boot_observe_binding(*images, symbols))
    reject('old-enter-progress-binder-on-new-image',
        lambda: owner.legacy.boot_progress_site_binding(*images, symbols, 'enter'))
    assert len(controls) == 31
    report = dict(schema='heptakernel.timer-activate-elf-layout-regression.v1',
        status='PASS_UNEXECUTED_ELF_LAYOUT', source_contract=source, integration_binding=integration,
        storage_binding=storage, physical_views=views, timer_binding=timer,
        boot_progress_binding=progress, boot_observe_binding=observation,
        native_call_binding=calls, retained_boundary_bindings=retained, rejected_controls=controls,
        actual_elf_bits=[64, 32], assembly_fixture_compilations=4, linked_layout_images=4,
        hia_compilations=0, native_object_binding_performed=False,
        whole_runtime_stack_proofs_performed=False, stubs_executed=False,
        native_entries=0, guest_executions=0, runtime_qualified=False)
    (output / 'report.json').write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    report = run(parser.parse_args().output)
    print(json.dumps(dict(status=report['status'], call_sites=len(report['native_call_binding']),
        retained_boundaries=len(report['retained_boundary_bindings']), controls=len(report['rejected_controls']),
        native_entries=0, guest_executions=0)))


if __name__ == '__main__':
    main()
