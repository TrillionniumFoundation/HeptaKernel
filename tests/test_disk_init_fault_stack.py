#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check the separate IST1 fault-stack proof against complete altered images.

No altered image is executed. A fresh complete runtime verifier establishes the
original candidate before lower-level proof controls refresh only copied image
identities and, where stated, copied native-text hashes.
"""
from __future__ import annotations
import argparse
import ast
import copy
import json
from pathlib import Path
import shutil
import struct
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Fault-stack qualification requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import build_disk_init_runtime as runtime
import check_disk_init_boot_stack as stack
import check_disk_init_fault_stack as fault

SCHEMA = 'heptakernel.disk-init-fault-stack-controls.v2'


def write_json(path, value):
    Path(path).write_text(json.dumps(value, indent=2, sort_keys=True) + '\n')


def source_paths():
    paths = {Path(__file__).resolve(), *fault.source_paths()}
    pending, seen = [Path(__file__).resolve()], set()
    while pending:
        path = pending.pop().resolve()
        if path in seen:
            continue
        assert path.is_relative_to(ROOT) and path.is_file()
        seen.add(path)
        for node in ast.walk(ast.parse(path.read_bytes())):
            names = []
            if isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module:
                names = [node.module, *(node.module + '.' + alias.name for alias in node.names)]
            for name in names:
                suffix = Path(*name.split('.')).with_suffix('.py')
                for candidate in (ROOT / suffix, ROOT / 'tools' / suffix, ROOT / 'tests' / suffix):
                    if candidate.is_file():
                        pending.append(candidate)
    return sorted(paths | seen)


def raw_at(executable, address, size):
    raw = Path(executable['linked']['path']).read_bytes()
    section = stack.elf(raw)['sections']['.text']
    offset = section['offset'] + address - section['address']
    assert section['offset'] <= offset and offset + size <= section['offset'] + section['size']
    return raw[offset:offset + size]



SHARED_CONTROL_NAMES = (
    'stub-zero-placeholder-value', 'stub-zero-placeholder-removed',
    'stub-vector-0', 'stub-vector-14', 'stub-vector-128', 'stub-vector-255',
    'stub-jump-mid-prefix', 'prefix-wrong-first-register', 'prefix-wrong-last-register',
    'prefix-reversed-direction', 'fatal-enables-interrupts', 'halt-replaced-with-nop',
    'halt-loop-target-changed', 'fault-top-symbol-mismatch', 'fault-record-symbol-mismatch',
    'elf-container-text-divergence', 'reachable-native-frame-insufficient-margin',
    'reachable-native-frame-exhausts-stack', 'changed-native-frame-stale-text-binding')
LEGACY_PREFIX_CONTROL_NAMES = (
    'prefix-wrong-copy-source', 'prefix-wrong-record-destination',
    'prefix-short-frame-copy', 'prefix-wrong-frame-copy-width',
    'prefix-wrong-control-register', 'prefix-wrong-cr2-slot', 'prefix-wrong-cr3-slot',
    'prefix-wrong-cr0-slot', 'prefix-wrong-cr4-slot', 'prefix-wrong-fatal-phase',
    'prefix-wrong-load-vector', 'prefix-wrong-or-error', 'prefix-narrow-vector-shift')
HIA_PUBLICATION_CONTROL_NAMES = (
    'publisher-read-cr2-source', 'publisher-read-cr2-target',
    'publisher-read-cr3-source', 'publisher-read-cr3-target',
    'publisher-read-cr0-source', 'publisher-read-cr0-target',
    'publisher-read-cr4-source', 'publisher-read-cr4-target',
    'publisher-push-cr4', 'publisher-push-cr0', 'publisher-push-cr3', 'publisher-push-cr2',
    'publisher-capture-source', 'publisher-capture-length',
    'publisher-record-destination', 'publisher-record-length',
    'publisher-runtime-destination', 'publisher-runtime-length',
    'publisher-call-target', 'publisher-call-replaced-by-jump',
    'publisher-release-too-short', 'publisher-release-too-long',
    'publisher-release-clobbers-diagnostic', 'publisher-release-narrow-stack',
    'publisher-full-diagnostic-stop-input', 'publisher-stop-call-target',
    'publisher-stop-stack-snapshot', 'publisher-stop-restore-rsp',
    'publisher-cannot-use-legacy-proof', 'publisher-unknown-proof-mode',
    'publisher-capture-view-receipt', 'publisher-capture-borrow-kind',
    'publisher-capture-frame-offset', 'publisher-record-root-extent',
    'publisher-runtime-root-alias', 'publisher-original-object-hash',
    'publisher-original-text-hash', 'publisher-original-object-text-stale',
    'publisher-native-frame-insufficient-margin', 'publisher-native-frame-exhausts-stack')
assert len(SHARED_CONTROL_NAMES) == 19
assert len(LEGACY_PREFIX_CONTROL_NAMES) == 13
assert len(HIA_PUBLICATION_CONTROL_NAMES) == 40
assert len(set(SHARED_CONTROL_NAMES + LEGACY_PREFIX_CONTROL_NAMES + HIA_PUBLICATION_CONTROL_NAMES)) == 72


def changed_images(output, name, executable, patches, *, refresh_native_hashes=True,
                   both=True, synchronize_publisher_object=False):
    directory = output / name
    directory.mkdir()
    changed = copy.deepcopy(executable)
    if synchronize_publisher_object:
        assert both and refresh_native_hashes and patches
        original_rows = executable['executable_binding']['images'][0]['native']
        chosen = [row for row in original_rows if fault.PUBLISHER_EXPORT in row['exports']]
        assert len(chosen) == 1
        original_row = chosen[0]
        original_path = Path(original_row['path'])
        original_identity = stack.identity(original_path)
        original = original_path.read_bytes()
        assert stack.sha(original) == original_row['object_sha256']
        parsed = stack.elf(original)
        section = parsed['sections']['.text']
        assert section['size'] == original_row['text_bytes']
        raw = bytearray(original)
        for address, before, after in patches:
            assert len(before) == len(after) and before != after
            relative = address - original_row['text_base']
            assert 0 <= relative and relative + len(before) <= section['size']
            offset = section['offset'] + relative
            assert raw[offset:offset + len(before)] == before
            raw[offset:offset + len(after)] = after
        path = directory / 'publisher-static-control.o'
        path.write_bytes(raw)
        text = raw[section['offset']:section['offset'] + section['size']]
        for image in changed['executable_binding']['images']:
            rows = [row for row in image['native'] if fault.PUBLISHER_EXPORT in row['exports']]
            assert len(rows) == 1
            row = rows[0]
            assert row['path'] == original_row['path'] and row['object_sha256'] == original_row['object_sha256']
            row.update(path=str(path), object_sha256=stack.sha(raw),
                       original_text_sha256=stack.sha(text))
        assert stack.identity(original_path) == original_identity
        write_json(directory / 'publisher-object-copy.json', dict(
            original=original_identity, copied=stack.identity(path),
            changed_object_executions=0, source_recompilation_claimed=False,
            original_qualification_transferred_to_changed_object=False,
            reason='static capacity witness; synchronize raw object and both loaded copies only'))
    for index, key in enumerate(('linked', 'image')):
        original = Path(executable[key]['path']).read_bytes()
        raw = bytearray(original)
        section = stack.elf(raw)['sections']['.text']
        if both or index == 0:
            for address, before, after in patches:
                assert len(before) == len(after) and before != after
                offset = section['offset'] + address - section['address']
                assert section['offset'] <= offset and offset + len(before) <= section['offset'] + section['size']
                assert raw[offset:offset + len(before)] == before
                raw[offset:offset + len(after)] = after
        path = directory / (key + '.elf')
        path.write_bytes(raw)
        changed[key] = stack.identity(path)
        if refresh_native_hashes:
            for row in changed['executable_binding']['images'][index]['native']:
                offset = section['offset'] + row['text_base'] - section['address']
                assert section['offset'] <= offset and offset + row['text_bytes'] <= section['offset'] + section['size']
                row['loaded_text_sha256'] = stack.sha(raw[offset:offset + row['text_bytes']])
    write_json(directory / 'executable.json', changed)
    write_json(directory / 'patches.json', [dict(address=address, before=before.hex(), after=after.hex())
                                           for address, before, after in patches])
    return changed


def reject(output, name, executable, physical, *, expected_publication_kind,
           patches=(), reason=None, refresh_native_hashes=True, both=True,
           physical_change=None, executable_change=None, synchronize_publisher_object=False):
    changed = changed_images(output, name, executable, patches,
        refresh_native_hashes=refresh_native_hashes, both=both,
        synchronize_publisher_object=synchronize_publisher_object)
    binding = copy.deepcopy(physical)
    if physical_change is not None:
        physical_change(binding)
    if executable_change is not None:
        executable_change(changed)
    directory = output / name
    write_json(directory / 'physical-binding.json', binding)
    write_json(directory / 'executable.json', changed)
    try:
        fault.prove(changed, binding, expected_publication_kind=expected_publication_kind)
    except stack.ProofError as error:
        observed = str(error)
        if reason is not None:
            expected = (reason,) if isinstance(reason, str) else tuple(reason)
            assert any(value in observed for value in expected), (name, expected, observed)
    else:
        raise AssertionError(('altered fault-stack input was accepted', name))
    result = dict(name=name, status='REJECT', reason=observed,
        expected_publication_kind=expected_publication_kind,
        image_identities_refreshed=True,
        native_loaded_hashes_refreshed=refresh_native_hashes,
        publisher_raw_object_synchronized=synchronize_publisher_object,
        changed_images_executed=0, changed_objects_executed=0, qemu_boots=0,
        images={key: changed[key] for key in ('linked', 'image')},
        physical_binding=stack.identity(directory / 'physical-binding.json'),
        copied_executable=stack.identity(directory / 'executable.json'),
        patch_manifest=stack.identity(directory / 'patches.json'))
    if synchronize_publisher_object:
        result['publisher_object_copy'] = stack.identity(directory / 'publisher-object-copy.json')
        result['copied_publisher_object'] = stack.identity(directory / 'publisher-static-control.o')
    write_json(directory / 'result.json', result)
    assert json.loads((directory / 'result.json').read_bytes()) == result
    return result


def reachable_frame(executable, baseline, *, publisher):
    owner = baseline['publisher_whole_native_object']
    interval = None if owner is None else (owner['text_base'], owner['text_base'] + owner['text_bytes'])
    candidates = []
    for function in baseline['functions']:
        if function['mode'] != 'native':
            continue
        start = function['start']
        in_publisher = interval is not None and interval[0] <= start < interval[1]
        if in_publisher != publisher:
            continue
        prefix = raw_at(executable, start, 11)
        if prefix[:7] == bytes.fromhex('554889e54881ec'):
            old = struct.unpack_from('<I', prefix, 7)[0]
            if 0 < old < 4096 and old % 16 == 0:
                candidates.append((start + 7, old, function))
    assert candidates, ('no independently reachable native imm32 capacity witness', publisher)
    return min(candidates, key=lambda row: row[2]['start'])


def set_publisher_row(executable, key, value):
    for image in executable['executable_binding']['images']:
        rows = [row for row in image['native'] if fault.PUBLISHER_EXPORT in row['exports']]
        assert len(rows) == 1
        rows[0][key] = value


def run_controls(runtime_report, output, *, expected_publication_kind=fault.PUBLICATION_KINDS[1]):
    assert expected_publication_kind in fault.PUBLICATION_KINDS
    published = expected_publication_kind == fault.PUBLICATION_KINDS[1]
    runtime_report = Path(runtime_report).resolve()
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    result = dict(schema=SCHEMA, status='FAIL', output=str(output),
        expected_publication_kind=expected_publication_kind,
        runtime_qualified=False, full_linux_acceptance='HOLD',
        qemu_boots=0, altered_image_executions=0, altered_object_executions=0,
        nested_fault_recovery_qualified=False, interrupt_or_nmi_qualified=False)
    try:
        original_report = runtime_report.read_bytes()
        baseline_runtime = runtime.verify_runtime(runtime_report)
        executable = baseline_runtime['executable']
        physical = baseline_runtime['physical_binding']
        symbols = physical['symbols']
        result['runtime_report'] = stack.identity(runtime_report)
        inputs = {str(path.relative_to(ROOT)): stack.identity(path) for path in source_paths()}
        for name, identity in inputs.items():
            target = output / 'inputs' / name
            target.parent.mkdir(parents=True, exist_ok=True)
            raw = (ROOT / name).read_bytes()
            assert stack.sha(raw) == identity['sha256']
            target.write_bytes(raw)
        native_paths = {Path(row['path']).resolve()
                        for row in executable['executable_binding']['images'][0]['native']}
        original_objects = {str(path): stack.identity(path) for path in sorted(native_paths)}
        write_json(output / 'original-native-objects.json', original_objects)
        tool = Path(shutil.which('objdump') or '').resolve()
        assert tool.is_file()
        tools = dict(objdump=stack.identity(tool), python=stack.identity(Path(sys.executable).resolve()))
        baseline = fault.prove(executable, physical, expected_publication_kind=expected_publication_kind)
        write_json(output / 'proof.json', baseline)
        assert baseline['schema'] == 'heptakernel.disk-init-fault-stack-proof.v2'
        assert baseline['status'] == 'PASS'
        assert baseline['expected_publication_kind'] == baseline['actual_publication_kind'] == expected_publication_kind
        assert baseline['initial_stack_bytes'] == 5 * 8 + 2 * 8 + 15 * 8 == 176
        assert baseline['fatal_transitive_bound_bytes'] == 24 + baseline['stop_native_transitive_bound_bytes']
        if published:
            publisher_bound = baseline['publisher_transitive_bound_bytes']
            stop_bound = baseline['stop_start_transitive_bound_bytes']
            assert baseline['fatal_path_kind'] == 'hia-stop-start-v1'
            assert baseline['capture_stack_bytes'] == 208 and baseline['temporary_control_bytes'] == 32
            assert baseline['publisher_call_return_bytes'] == 8
            assert baseline['fatal_transitive_bound_bytes'] == 24 + stop_bound
            assert baseline['component_bounds'] == dict(captured_entry=208,
                publisher_call=216 + publisher_bound, restored_fail_stop=200 + stop_bound)
            assert baseline['publisher_whole_native_object'] is not None
            assert baseline['full_diagnostic_not_zero_status_guard'] is True
            assert baseline['standalone_bound_reused'] is False
            assert publisher_bound <= 3880 and stop_bound <= 3896
            intervals = baseline['live_stack_intervals']
            top = symbols['fault_top']
            assert intervals['capture'] == [top - 208, top]
            assert intervals['publisher_return_slot'] == [top - 216, top - 208]
            assert intervals['publisher_native_frames'] == [top - 216 - publisher_bound, top - 216]
            assert intervals['restored_original_frame'] == [top - 176, top]
            assert intervals['stop_native_envelope'] == [top - 200 - stop_bound, top - 176]
            assert intervals['released_temporary_prefix'] == [top - 208, top - 176]
            assert intervals['publisher_and_stop_are_sequential'] is True
            assert intervals['temporary_prefix_dead_before_stop'] is True
        else:
            assert baseline['capture_stack_bytes'] == 176 and baseline['temporary_control_bytes'] == 0
            assert baseline['publisher_call_return_bytes'] == baseline['publisher_transitive_bound_bytes'] == 0
            assert baseline['publisher_whole_native_object'] is baseline['live_stack_intervals'] is None
            assert baseline['component_bounds'] == dict(captured_entry=176,
                publisher_call=176, restored_fail_stop=176 + baseline['fatal_transitive_bound_bytes'])
        assert baseline['maximum_stack_bytes'] == max(baseline['component_bounds'].values())
        assert baseline['required_stack_bytes'] == 3 * baseline['maximum_stack_bytes'] + 4096 <= 16384
        assert symbols['fault_top'] - symbols['fault_stack'] == 16384
        assert len(baseline['stubs']) == 256
        assert [row['vector'] for row in baseline['stubs']] == list(range(256))
        stubs = {row['vector']: row for row in baseline['stubs']}
        parts = baseline['fatal_prefix']['parts']
        assert isinstance(parts, dict)
        controls = []
        def patch(name, address, after, *, before=None, **kwargs):
            expected = raw_at(executable, address, len(after)) if before is None else before
            controls.append(reject(output, name, executable, physical,
                expected_publication_kind=expected_publication_kind,
                patches=[(address, expected, after)], **kwargs))
        def part(name):
            row = parts[name]
            raw = bytes.fromhex(row['hex'])
            assert raw == raw_at(executable, row['address'], len(raw))
            return row['address'], raw
        # The first ten controls bind the unchanged normalized entry and GPR save.
        zero = stubs[0]
        assert raw_at(executable, zero['site'], 2) == b'\x6a\x00'
        patch('stub-zero-placeholder-value', zero['site'] + 1, b'\x01', before=b'\x00')
        patch('stub-zero-placeholder-removed', zero['site'], b'\x90\x90', before=b'\x6a\x00')
        for vector in (0, 14, 128, 255):
            row = stubs[vector]
            at = row['vector_push_address']
            if vector <= 127:
                wanted = b'\x6a' + bytes([vector])
                assert raw_at(executable, at, 2) == wanted
                patch('stub-vector-' + str(vector), at + 1, bytes([vector ^ 1]),
                      before=bytes([vector]))
            else:
                wanted = b'\x68' + struct.pack('<I', vector)
                assert raw_at(executable, at, 5) == wanted
                patch('stub-vector-' + str(vector), at + 1, struct.pack('<I', vector ^ 1),
                      before=struct.pack('<I', vector))
        jump_at = stubs[14]['jump_address']
        opcode = raw_at(executable, jump_at, 1)
        width = 2 if opcode == b'\xeb' else 5
        assert opcode in (b'\xeb', b'\xe9')
        old_jump = raw_at(executable, jump_at, width)
        delta = int.from_bytes(old_jump[1:], 'little', signed=True)
        assert jump_at + width + delta == symbols['fatal_trap']
        changed_delta = delta + 1
        patch('stub-jump-mid-prefix', jump_at + 1,
              changed_delta.to_bytes(width - 1, 'little', signed=True), before=old_jump[1:])
        at, raw = part('push_rax')
        patch('prefix-wrong-first-register', at, b'\x51', before=b'\x50')
        at, raw = part('push_r15')
        patch('prefix-wrong-last-register', at, b'\x41\x56', before=b'\x41\x57')
        at, raw = part('clear_direction')
        patch('prefix-reversed-direction', at, b'\xfd', before=b'\xfc')
        if published:
            # Four architectural sources and four independent GPR destinations.
            for register, encoded in (('cr2', '410f20d0'), ('cr3', '410f20d9'),
                                      ('cr0', '410f20c2'), ('cr4', '410f20e3')):
                at, raw = part('read_' + register)
                assert raw == bytes.fromhex(encoded)
                patch('publisher-read-' + register + '-source', at + 3,
                      bytes([raw[3] ^ 8]), before=raw[3:],
                      reason='fatal capture prefix byte binding failed')
                patch('publisher-read-' + register + '-target', at + 3,
                      bytes([raw[3] ^ 1]), before=raw[3:],
                      reason='fatal capture prefix byte binding failed')
            for register, encoded in (('cr4', '4153'), ('cr0', '4152'),
                                      ('cr3', '4151'), ('cr2', '4150')):
                at, raw = part('push_' + register)
                assert raw == bytes.fromhex(encoded)
                patch('publisher-push-' + register, at + 1, bytes([raw[1] ^ 1]),
                      before=raw[1:], reason='fatal capture prefix byte binding failed')
            at, raw = part('capture_source')
            assert raw == bytes.fromhex('4889e7')
            patch('publisher-capture-source', at, bytes.fromhex('4889ef'), before=raw,
                  reason='fatal capture prefix byte binding failed')
            for part_name, control_name, opcode, value, replacement in (
                    ('capture_length', 'publisher-capture-length', b'\xbe', 208, 176),
                    ('record_length', 'publisher-record-length', b'\xb9', 256, 255),
                    ('runtime_length', 'publisher-runtime-length', b'\x41\xb9', 512, 511)):
                at, raw = part(part_name)
                assert raw == opcode + struct.pack('<I', value)
                patch(control_name, at + len(opcode), struct.pack('<I', replacement),
                      before=struct.pack('<I', value), reason='fatal capture prefix byte binding failed')
            for part_name, control_name, opcode in (
                    ('record_destination', 'publisher-record-destination', bytes.fromhex('488d15')),
                    ('runtime_destination', 'publisher-runtime-destination', bytes.fromhex('4c8d05'))):
                at, raw = part(part_name)
                assert len(raw) == 7 and raw[:3] == opcode
                displacement = struct.unpack_from('<i', raw, 3)[0]
                patch(control_name, at + 3, struct.pack('<i', displacement + 8),
                      before=raw[3:], reason='fatal capture prefix byte binding failed')
            at, raw = part('call_publisher')
            assert len(raw) == 5 and raw[0] == 0xe8
            assert at == symbols['fault_publish_call_site'] and at + 5 == symbols['fault_publish_call_return']
            displacement = struct.unpack_from('<i', raw, 1)[0]
            patch('publisher-call-target', at + 1, struct.pack('<i', displacement + 1),
                  before=raw[1:], reason='fatal capture prefix byte binding failed')
            patch('publisher-call-replaced-by-jump', at, b'\xe9', before=b'\xe8',
                  reason='fatal capture prefix byte binding failed')
            at, raw = part('release_capture')
            assert raw == bytes.fromhex('4883c420')
            assert at == symbols['fault_publish_call_return'] and at + 4 == symbols['fatal_status']
            for name, after in (('publisher-release-too-short', bytes.fromhex('4883c410')),
                                ('publisher-release-too-long', bytes.fromhex('4883c430')),
                                ('publisher-release-clobbers-diagnostic', bytes.fromhex('4883c020')),
                                ('publisher-release-narrow-stack', bytes.fromhex('4083c420'))):
                patch(name, at, after, before=raw, reason='fatal capture prefix byte binding failed')
            at = symbols['stop_start_arguments_site']
            patch('publisher-full-diagnostic-stop-input', at, bytes.fromhex('4189c0'),
                  before=bytes.fromhex('4989c0'),
                  reason='fault publisher original full-diagnostic stop-start envelope changed')
            at = symbols['stop_report_call_site']
            raw = raw_at(executable, at, 5)
            assert raw[0] == 0xe8
            displacement = struct.unpack_from('<i', raw, 1)[0]
            patch('publisher-stop-call-target', at + 1, struct.pack('<i', displacement + 1),
                  before=raw[1:], reason='fault publisher original full-diagnostic stop-start envelope changed')
            patch('publisher-stop-stack-snapshot', symbols['stop_report_arguments_site'] + 2,
                  bytes.fromhex('4989ec'), before=bytes.fromhex('4989e4'),
                  reason='fault publisher original full-diagnostic stop-start envelope changed')
            patch('publisher-stop-restore-rsp', symbols['stop_report_call_return'],
                  bytes.fromhex('4c89e5'), before=bytes.fromhex('4c89e4'),
                  reason='fault publisher original full-diagnostic stop-start envelope changed')
            controls.append(reject(output, 'publisher-cannot-use-legacy-proof', executable, physical,
                expected_publication_kind=fault.PUBLICATION_KINDS[0],
                reason='fault publication mode differs from actual ELF labels or export'))
            controls.append(reject(output, 'publisher-unknown-proof-mode', executable, physical,
                expected_publication_kind='hia-fault-publish-v0',
                reason='unsupported explicit fault publication kind'))
            controls.append(reject(output, 'publisher-capture-view-receipt', executable, physical,
                expected_publication_kind=expected_publication_kind,
                physical_change=lambda value: value['native_fault_publish_views'][0].__setitem__(
                    'address', symbols['fault_top'] - 192),
                reason='fault publisher physical view receipt changed'))
            controls.append(reject(output, 'publisher-capture-borrow-kind', executable, physical,
                expected_publication_kind=expected_publication_kind,
                physical_change=lambda value: value['native_fault_publish_views'][0].__setitem__('readonly', False),
                reason='fault publisher physical view receipt changed'))
            controls.append(reject(output, 'publisher-capture-frame-offset', executable, physical,
                expected_publication_kind=expected_publication_kind,
                physical_change=lambda value: value['native_fault_publish_containment']['capture_regions'].__setitem__(
                    'original_frame', [24, 176]),
                reason='fault publisher physical view receipt changed'))
            controls.append(reject(output, 'publisher-record-root-extent', executable, physical,
                expected_publication_kind=expected_publication_kind,
                physical_change=lambda value: next(row for row in value['resident_roots']
                    if row['name'] == 'fault_record').__setitem__('bytes', 264),
                reason='fault physical root extent changed: fault_record'))
            controls.append(reject(output, 'publisher-runtime-root-alias', executable, physical,
                expected_publication_kind=expected_publication_kind,
                physical_change=lambda value: value['symbols'].__setitem__('runtime_state', symbols['runtime_state'] + 8),
                reason='fault stack/control/root symbol differs from linked image'))
            controls.append(reject(output, 'publisher-original-object-hash', executable, physical,
                expected_publication_kind=expected_publication_kind,
                executable_change=lambda value: set_publisher_row(value, 'object_sha256', '0' * 64),
                reason='fault publisher original object/source admission failed'))
            controls.append(reject(output, 'publisher-original-text-hash', executable, physical,
                expected_publication_kind=expected_publication_kind,
                executable_change=lambda value: set_publisher_row(value, 'original_text_sha256', '0' * 64),
                reason='fault publisher complete raw-object anchor changed'))
        else:
            # These thirteen cases remain explicit legacy-only inventory.
            # They acquire no execution or rejection credit in the HIA campaign.
            at, raw = part('snapshot_source')
            patch('prefix-wrong-copy-source', at, b'\x48\x89\xee', before=b'\x48\x89\xe6')
            at, raw = part('record_destination')
            assert raw[:3] == b'\x48\x8d\x3d' and len(raw) == 7
            displacement = struct.unpack_from('<i', raw, 3)[0]
            patch('prefix-wrong-record-destination', at + 3, struct.pack('<i', displacement + 8), before=raw[3:])
            at, raw = part('snapshot_words')
            assert raw == b'\xb9\x16\x00\x00\x00'
            patch('prefix-short-frame-copy', at + 1, struct.pack('<I', 21), before=struct.pack('<I', 22))
            at, raw = part('copy_frame')
            assert raw == b'\xf3\x48\xa5'
            patch('prefix-wrong-frame-copy-width', at, b'\xf3\x90\xa5', before=raw)
            at, raw = part('read_cr2')
            patch('prefix-wrong-control-register', at, b'\x0f\x20\xd8', before=b'\x0f\x20\xd0')
            for register in ('cr2', 'cr3', 'cr0', 'cr4'):
                at, raw = part('save_' + register)
                assert raw[:3] == b'\x48\x89\x05' and len(raw) == 7
                displacement = struct.unpack_from('<i', raw, 3)[0]
                patch('prefix-wrong-' + register + '-slot', at + 3,
                      struct.pack('<i', displacement + 8), before=raw[3:])
            at, raw = part('publish_phase')
            assert raw[:3] == b'\x48\xc7\x05' and len(raw) == 11
            assert raw[-4:] == struct.pack('<I', 15)
            patch('prefix-wrong-fatal-phase', at + 7, struct.pack('<I', 14), before=raw[-4:])
            for label, amount in (('load_vector', 8), ('or_error', -8)):
                at, raw = part(label)
                assert len(raw) == 7
                displacement = struct.unpack_from('<i', raw, 3)[0]
                patch('prefix-wrong-' + label.replace('_', '-'), at + 3,
                      struct.pack('<i', displacement + amount), before=raw[3:])
            at, raw = part('shift_vector')
            assert raw == b'\x48\xc1\xe0\x20'
            patch('prefix-narrow-vector-shift', at + 3, b'\x1f', before=b'\x20')
        patch('fatal-enables-interrupts', symbols['fatal_status'], b'\xfb', before=b'\xfa')
        patch('halt-replaced-with-nop', symbols['halt_forever'] + 1, b'\x90', before=b'\xf4')
        patch('halt-loop-target-changed', symbols['halt_forever'] + 3, b'\xfb', before=b'\xfc')
        # A copied, consistently renamed physical symbol still must agree with
        # both ELF symbol tables. This tests the binding rather than capacity.
        controls.append(reject(output, 'fault-top-symbol-mismatch', executable, physical,
            expected_publication_kind=expected_publication_kind,
            physical_change=lambda value: value['symbols'].__setitem__('fault_top', symbols['fault_top'] + 16)))
        controls.append(reject(output, 'fault-record-symbol-mismatch', executable, physical,
            expected_publication_kind=expected_publication_kind,
            physical_change=lambda value: value['symbols'].__setitem__('fault_record', symbols['fault_record'] + 16)))
        patch('elf-container-text-divergence', symbols['fatal_status'], b'\x90',
              before=b'\xfa', both=False)
        # The shared capacity witnesses are independently reachable from fatal_status,
        # never selected from the publisher merely because its text sorts first.
        frame_at, old_frame, function = reachable_frame(executable, baseline, publisher=False)
        result['capacity_control_function'] = dict(start=function['start'], mode=function['mode'],
            original_frame_bytes=old_frame, patch_address=frame_at, graph='restored-fail-stop')
        patch('reachable-native-frame-insufficient-margin', frame_at, struct.pack('<I', 8192),
              before=struct.pack('<I', old_frame), reason='fault stack lacks required transitive-bound margin')
        patch('reachable-native-frame-exhausts-stack', frame_at, struct.pack('<I', 16384),
              before=struct.pack('<I', old_frame), reason='stack extent exhausted')
        patch('changed-native-frame-stale-text-binding', frame_at, struct.pack('<I', old_frame + 16),
              before=struct.pack('<I', old_frame), refresh_native_hashes=False,
              reason='bound native text changed')
        if published:
            frame_at, old_frame, function = reachable_frame(executable, baseline, publisher=True)
            result['publisher_capacity_control_function'] = dict(
                start=function['start'], mode=function['mode'], original_frame_bytes=old_frame,
                patch_address=frame_at, graph='ordinary-fault-publisher',
                complete_original_object_copied=True, both_loaded_images_synchronized=True)
            # Updating loaded-text hashes alone must fail the raw-object comparison.
            patch('publisher-original-object-text-stale', frame_at, struct.pack('<I', old_frame + 16),
                  before=struct.pack('<I', old_frame),
                  reason='fault publisher whole native text differs from original object')
            # These controls also copy/update the raw publisher object. Its metadata,
            # relocations, exports and all bytes except this imm32 stay unchanged.
            # Baseline qualification is not transferred to that changed object.
            # An 8192-byte allocation is within the physical extent but necessarily
            # exceeds the fixed 3x+4096 reserve. A 16384-byte frame exceeds the extent.
            patch('publisher-native-frame-insufficient-margin', frame_at, struct.pack('<I', 8192),
                  before=struct.pack('<I', old_frame), synchronize_publisher_object=True,
                  reason='fault stack lacks required transitive-bound margin')
            patch('publisher-native-frame-exhausts-stack', frame_at, struct.pack('<I', 16384),
                  before=struct.pack('<I', old_frame), synchronize_publisher_object=True,
                  reason='stack extent exhausted')
        expected_names = SHARED_CONTROL_NAMES + (
            HIA_PUBLICATION_CONTROL_NAMES if published else LEGACY_PREFIX_CONTROL_NAMES)
        assert len(controls) == len(expected_names) == (59 if published else 32)
        assert {row['name'] for row in controls} == set(expected_names)
        assert all(row['status'] == 'REJECT' and row['changed_images_executed'] == 0 and
                   row['changed_objects_executed'] == 0 for row in controls)
        assert sum(row['publisher_raw_object_synchronized'] for row in controls) == (2 if published else 0)
        assert runtime_report.read_bytes() == original_report
        assert {str(path.relative_to(ROOT)) for path in source_paths()} == set(inputs)
        for name, before in inputs.items():
            assert stack.identity(ROOT / name) == before
            assert stack.sha((output / 'inputs' / name).read_bytes()) == before['sha256']
        for before in tools.values():
            assert stack.identity(before['path']) == before
        for path, before in original_objects.items():
            assert stack.identity(path) == before
        for key in ('linked', 'image'):
            assert stack.identity(executable[key]['path']) == executable[key]
        artifacts = {str(path.relative_to(output)): stack.identity(path)
                     for path in sorted(output.rglob('*')) if path.is_file()}
        write_json(output / 'artifacts.json', artifacts)
        assert all(stack.identity(output / name) == before for name, before in artifacts.items())
        result.update(status='PASS', rejection_controls=len(controls), controls=controls,
            actual_publication_kind=baseline['actual_publication_kind'],
            shared_rejection_controls=len(SHARED_CONTROL_NAMES),
            hia_publication_rejection_controls=40 if published else 0,
            legacy_prefix_rejection_controls=0 if published else 13,
            legacy_prefix_control_inventory=list(LEGACY_PREFIX_CONTROL_NAMES),
            hia_publication_control_inventory=list(HIA_PUBLICATION_CONTROL_NAMES),
            complete_named_control_inventory_checked=True,
            original_runtime_verified=True, original_images_unchanged=True,
            original_native_objects_reread=True, all_inputs_reread=True,
            source_inputs=inputs, tools=tools,
            initial_stack_bytes=baseline['initial_stack_bytes'],
            capture_stack_bytes=baseline['capture_stack_bytes'],
            temporary_control_bytes=baseline['temporary_control_bytes'],
            publisher_transitive_bound_bytes=baseline['publisher_transitive_bound_bytes'],
            stop_native_transitive_bound_bytes=baseline['stop_native_transitive_bound_bytes'],
            stop_start_transitive_bound_bytes=baseline['stop_start_transitive_bound_bytes'],
            fatal_transitive_bound_bytes=baseline['fatal_transitive_bound_bytes'],
            component_bounds=baseline['component_bounds'],
            maximum_stack_bytes=baseline['maximum_stack_bytes'],
            required_stack_bytes=baseline['required_stack_bytes'],
            reserved_stack_bytes=16384, proof=stack.identity(output / 'proof.json'),
            original_native_object_manifest=stack.identity(output / 'original-native-objects.json'),
            complete_artifact_manifest=stack.identity(output / 'artifacts.json'),
            controls_use_copied_images_with_refreshed_identities=True,
            meaningful_native_capacity_and_margin_controls=True,
            publisher_and_stop_capacity_witnesses_separate=published,
            copied_publisher_objects_executed=0)
    except BaseException as error:
        result['error'] = repr(error)
        raise
    finally:
        write_json(output / 'report.json', result)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--runtime-report', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--expected-publication-kind', choices=fault.PUBLICATION_KINDS,
                        default=fault.PUBLICATION_KINDS[1])
    args = parser.parse_args()
    result = run_controls(args.runtime_report, args.output,
                          expected_publication_kind=args.expected_publication_kind)
    print(json.dumps({key: result[key] for key in (
        'status', 'rejection_controls', 'actual_publication_kind', 'initial_stack_bytes',
        'capture_stack_bytes', 'publisher_transitive_bound_bytes',
        'fatal_transitive_bound_bytes', 'maximum_stack_bytes', 'required_stack_bytes',
        'reserved_stack_bytes', 'qemu_boots', 'runtime_qualified')}))


if __name__ == '__main__':
    main()
