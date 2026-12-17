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


def changed_images(output, name, executable, patches, *, refresh_native_hashes=True, both=True):
    directory = output / name
    directory.mkdir()
    changed = copy.deepcopy(executable)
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
                assert 0 <= offset and offset + row['text_bytes'] <= len(raw)
                row['loaded_text_sha256'] = stack.sha(raw[offset:offset + row['text_bytes']])
    write_json(directory / 'executable.json', changed)
    write_json(directory / 'patches.json', [dict(address=address, before=before.hex(), after=after.hex())
                                           for address, before, after in patches])
    return changed


def reject(output, name, executable, physical, *, patches=(), reason=None,
           refresh_native_hashes=True, both=True, physical_change=None, executable_change=None,
           capture_kind=fault.CAPTURE_KINDS[0], expected_stop_kind=stack.STOP_KINDS[0]):
    changed = changed_images(output, name, executable, patches,
                             refresh_native_hashes=refresh_native_hashes, both=both)
    binding = copy.deepcopy(physical)
    if physical_change is not None:
        physical_change(binding)
    if executable_change is not None:
        executable_change(changed)
    directory = output / name
    write_json(directory / 'physical-binding.json', binding)
    write_json(directory / 'executable.json', changed)
    try:
        fault.prove(changed, binding, expected_capture_kind=capture_kind,
                    expected_stop_kind=expected_stop_kind)
    except stack.ProofError as error:
        observed = str(error)
        if reason is not None:
            expected = (reason,) if isinstance(reason, str) else tuple(reason)
            assert any(value in observed for value in expected), (name, expected, observed)
    else:
        raise AssertionError(('altered fault-stack input was accepted', name))
    result = dict(name=name, status='REJECT', reason=observed,
        image_identities_refreshed=True,
        native_loaded_hashes_refreshed=refresh_native_hashes,
        changed_images_executed=0, qemu_boots=0,
        images={key: changed[key] for key in ('linked', 'image')},
        physical_binding=stack.identity(directory / 'physical-binding.json'),
        copied_executable=stack.identity(directory / 'executable.json'),
        patch_manifest=stack.identity(directory / 'patches.json'))
    write_json(directory / 'result.json', result)
    assert json.loads((directory / 'result.json').read_bytes()) == result
    return result


def run_controls(runtime_report, output, *, capture_kind=fault.CAPTURE_KINDS[0],
                 expected_stop_kind=stack.STOP_KINDS[0]):
    runtime_report = Path(runtime_report).resolve()
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    result = dict(schema=SCHEMA, status='FAIL', output=str(output),
        capture_path_kind=capture_kind,
        runtime_qualified=False, full_linux_acceptance='HOLD',
        qemu_boots=0, altered_image_executions=0,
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
        tool = Path(shutil.which('objdump') or '').resolve()
        assert tool.is_file()
        tools = dict(objdump=stack.identity(tool), python=stack.identity(Path(sys.executable).resolve()))
        baseline = fault.prove(executable, physical, expected_capture_kind=capture_kind,
                               expected_stop_kind=expected_stop_kind)
        assert baseline['fatal_path_kind'] == expected_stop_kind
        write_json(output / 'proof.json', baseline)
        assert baseline['status'] == 'PASS'
        assert baseline['initial_stack_bytes'] == 5 * 8 + 2 * 8 + 15 * 8 == 176
        assert baseline['capture_path_kind'] == capture_kind
        assert baseline['maximum_stack_bytes'] == max(
            176 + baseline['fatal_transitive_bound_bytes'], baseline['publication_maximum_stack_bytes'])
        assert baseline['required_stack_bytes'] == 3 * baseline['maximum_stack_bytes'] + 4096 <= 16384
        assert symbols['fault_top'] - symbols['fault_stack'] == 16384
        assert len(baseline['stubs']) == 256
        assert [row['vector'] for row in baseline['stubs']] == list(range(256))
        stubs = {row['vector']: row for row in baseline['stubs']}
        parts = baseline['fatal_prefix']['parts']
        assert isinstance(parts, dict)
        controls = []
        def reject_case(*arguments, **options):
            options.setdefault('expected_stop_kind', expected_stop_kind)
            return reject(*arguments, **options)
        def patch(name, address, after, *, before=None, **kwargs):
            expected = raw_at(executable, address, len(after)) if before is None else before
            controls.append(reject_case(output, name, executable, physical,
                patches=[(address, expected, after)], capture_kind=capture_kind, **kwargs))
        def part(name):
            row = parts[name]
            raw = bytes.fromhex(row['hex'])
            assert raw == raw_at(executable, row['address'], len(raw))
            return row['address'], raw
        # Byte-binding controls use independent expected encodings and leave all
        # image identities fresh. They do not rely on a stale saved-file hash.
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
        if capture_kind == fault.CAPTURE_KINDS[0]:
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
        else:
            assert baseline['native_capture_call']['caller_debt'] == 208
            assert baseline['publication_maximum_stack_bytes'] == (
                176 + 32 + 8 + baseline['publisher_transitive_bound_bytes'])
            assert baseline['fatal_prefix']['bytes'] == 82
            for register in ('cr4', 'cr0', 'cr3', 'cr2'):
                at, raw = part('read_' + register)
                other = bytes.fromhex('0f 20 d8' if register == 'cr2' else '0f 20 d0')
                patch('prefix-wrong-' + register + '-read', at, other, before=raw)
                at, raw = part('push_' + register)
                patch('prefix-missing-' + register + '-push', at, b'\x90', before=b'\x50')
            at, raw = part('capture_source')
            patch('prefix-wrong-capture-source', at, bytes.fromhex('48 89 ef'), before=raw)
            for label, width, count in (('capture_bytes', 1, 208), ('record_bytes', 1, 256),
                                        ('runtime_bytes', 2, 512)):
                at, raw = part(label)
                assert raw[width:] == struct.pack('<I', count)
                patch('prefix-short-' + label.replace('_', '-'), at + width,
                      struct.pack('<I', count - 1), before=raw[width:])
            for label in ('record_destination', 'runtime_destination'):
                at, raw = part(label)
                assert len(raw) == 7
                displacement = struct.unpack_from('<i', raw, 3)[0]
                patch('prefix-wrong-' + label.replace('_', '-'), at + 3,
                      struct.pack('<i', displacement + 8), before=raw[3:])
            at, raw = part('publisher_call')
            assert len(raw) == 5 and raw[0] == 0xe8
            patch('prefix-wrong-native-publisher', at + 1,
                  struct.pack('<i', symbols['native_disk_init_stop_report'] - (at + 5)), before=raw[1:])
            at, raw = part('restore_controls')
            assert raw == bytes.fromhex('48 83 c4 20')
            patch('prefix-incomplete-control-release', at + 3, b'\x18', before=b'\x20')
            patch('prefix-clobbered-diagnostic', at + 2, b'\xc0', before=b'\xc4')
        patch('fatal-enables-interrupts', symbols['fatal_status'], b'\xfb', before=b'\xfa')
        patch('halt-replaced-with-nop', symbols['halt_forever'] + 1, b'\x90', before=b'\xf4')
        patch('halt-loop-target-changed', symbols['halt_forever'] + 3, b'\xfb', before=b'\xfc')
        # A copied, consistently renamed physical symbol still must agree with
        # both ELF symbol tables. This tests the binding rather than capacity.
        controls.append(reject_case(output, 'fault-top-symbol-mismatch', executable, physical,
            capture_kind=capture_kind,
            physical_change=lambda value: value['symbols'].__setitem__('fault_top', symbols['fault_top'] + 16)))
        controls.append(reject_case(output, 'fault-record-symbol-mismatch', executable, physical,
            capture_kind=capture_kind,
            physical_change=lambda value: value['symbols'].__setitem__('fault_record', symbols['fault_record'] + 16)))
        patch('elf-container-text-divergence', symbols['fatal_status'], b'\x90',
              before=b'\xfa', both=False)
        # Locate a reachable native frame from the original fatal call graph.
        # Every selected function comes from the successful baseline proof.
        frame = None
        for function in baseline['functions']:
            if function['mode'] != 'native':
                continue
            start = function['start']
            prefix = raw_at(executable, start, 11)
            if prefix[:7] == bytes.fromhex('554889e54881ec'):
                old = struct.unpack_from('<I', prefix, 7)[0]
                if 0 < old < 4096 and old % 16 == 0:
                    frame = (start + 7, old, function)
                    break
        assert frame is not None, 'no reachable native imm32 frame available for meaningful capacity controls'
        frame_at, old_frame, function = frame
        result['capacity_control_function'] = dict(start=function['start'], mode=function['mode'],
                                                   original_frame_bytes=old_frame, patch_address=frame_at)
        patch('reachable-native-frame-insufficient-margin', frame_at, struct.pack('<I', 8192),
              before=struct.pack('<I', old_frame), reason='fault stack lacks required transitive-bound margin')
        patch('reachable-native-frame-exhausts-stack', frame_at, struct.pack('<I', 16384),
              before=struct.pack('<I', old_frame), reason='stack extent exhausted')
        patch('changed-native-frame-stale-text-binding', frame_at, struct.pack('<I', old_frame + 16),
              before=struct.pack('<I', old_frame), refresh_native_hashes=False,
              reason='bound native text changed')
        if capture_kind == fault.CAPTURE_KINDS[1]:
            publisher_at = symbols[fault.PUBLISH_EXPORT]
            prefix = raw_at(executable, publisher_at, 11)
            assert prefix[:7] == bytes.fromhex('554889e54881ec')
            old = struct.unpack_from('<I', prefix, 7)[0]
            assert 0 < old < 4096 and old % 16 == 0
            patch('publisher-frame-insufficient-margin', publisher_at + 7, struct.pack('<I', 8192),
                  before=struct.pack('<I', old), reason='fault stack lacks required transitive-bound margin')
            patch('publisher-frame-exhausts-stack', publisher_at + 7, struct.pack('<I', 16384),
                  before=struct.pack('<I', old), reason='stack extent exhausted')
            patch('publisher-frame-stale-text-binding', publisher_at + 7, struct.pack('<I', old + 16),
                  before=struct.pack('<I', old), refresh_native_hashes=False,
                  reason='bound native text changed')
            controls.append(reject_case(output, 'wrong-capture-kind', executable, physical,
                                   capture_kind=fault.CAPTURE_KINDS[0]))
        preserved_controls = 40 if capture_kind == fault.CAPTURE_KINDS[1] else 32
        assert len(controls) == preserved_controls
        added_stop_controls = 0
        if expected_stop_kind == stack.STOP_KINDS[1]:
            stop_parts = baseline['stop_binding']['parts']
            # Authored instruction mutations; both image identities stay fresh.
            stop_mutations = [
                ('status-scalar-narrowed', 'status_scalar', 0, b'\x49', b'\x41'),
                ('status-from-other-register', 'status_scalar', 2, b'\xc0', b'\xc8'),
                ('runtime-length', 'runtime_bytes', 1, struct.pack('<I',512), struct.pack('<I',511)),
                ('observation-length', 'observation_bytes', 1, struct.pack('<I',16), struct.pack('<I',15)),
                ('r12-save-changed', 'save_r12', 1, b'\x54', b'\x55'),
                ('original-rsp-not-captured', 'save_rsp', 2, b'\xe4', b'\xe5'),
                ('alignment-mask-changed', 'align_rsp', 3, b'\xf0', b'\xf8'),
                ('stack-restore-changed', 'restore_rsp', 2, b'\xe4', b'\xec'),
                ('r12-pop-changed', 'restore_r12', 1, b'\x5c', b'\x5d'),
            ]
            for name, part_name, offset, before, after in stop_mutations:
                row = stop_parts[part_name]
                raw = bytes.fromhex(row['hex'])
                assert raw[offset:offset+len(before)] == before
                patch('stop-start-'+name,row['address']+offset,after,before=before,
                  reason='stop envelope byte binding failed')
            for part_name in ('runtime_root','observation_root'):
                row = stop_parts[part_name]
                raw = bytes.fromhex(row['hex'])
                assert len(raw) == 7 and raw[:3] in (bytes.fromhex('488d3d'),bytes.fromhex('488d15'))
                before = raw[3:]
                after = struct.pack('<i',struct.unpack('<i',before)[0]+8)
                name,offset = part_name+'-displaced',3
                patch('stop-start-'+name,row['address']+offset,after,before=before,
                  reason='stop envelope byte binding failed')
            row = stop_parts['native_call']
            raw = bytes.fromhex(row['hex'])
            assert len(raw)==5 and raw[:1]==b'\xe8'
            name,offset,before = 'wrong-native-target',1,raw[1:]
            after = struct.pack('<i',symbols['native_disk_init_stop_report']-(row['address']+5))
            patch('stop-start-'+name,row['address']+offset,after,before=before,
                  reason='stop envelope byte binding failed')
            controls.append(reject_case(output,'wrong-explicit-stop-kind',executable,physical,
                capture_kind=capture_kind,expected_stop_kind=stack.STOP_KINDS[0]))
            added_stop_controls = 13
        expected_controls = preserved_controls + added_stop_controls
        assert len(controls) == expected_controls and len({row['name'] for row in controls}) == expected_controls
        assert all(row['status'] == 'REJECT' and row['changed_images_executed'] == 0 for row in controls)
        assert runtime_report.read_bytes() == original_report
        assert {str(path.relative_to(ROOT)) for path in source_paths()} == set(inputs)
        for name, before in inputs.items():
            assert stack.identity(ROOT / name) == before
            assert stack.sha((output / 'inputs' / name).read_bytes()) == before['sha256']
        for before in tools.values():
            assert stack.identity(before['path']) == before
        for key in ('linked', 'image'):
            assert stack.identity(executable[key]['path']) == executable[key]
        artifacts = {str(path.relative_to(output)): stack.identity(path)
                     for path in sorted(output.rglob('*')) if path.is_file()}
        write_json(output / 'artifacts.json', artifacts)
        assert all(stack.identity(output / name) == before for name, before in artifacts.items())
        result.update(status='PASS', rejection_controls=len(controls), controls=controls,
            preserved_rejection_controls=preserved_controls,
            stop_argument_alignment_restore_controls=added_stop_controls,
            expected_stop_kind=expected_stop_kind, fatal_path_kind=baseline['fatal_path_kind'],
            stop_binding=baseline['stop_binding'],
            original_runtime_verified=True, original_images_unchanged=True,
            all_inputs_reread=True, source_inputs=inputs, tools=tools,
            initial_stack_bytes=baseline['initial_stack_bytes'],
            fatal_transitive_bound_bytes=baseline['fatal_transitive_bound_bytes'],
            maximum_stack_bytes=baseline['maximum_stack_bytes'],
            required_stack_bytes=baseline['required_stack_bytes'],
            reserved_stack_bytes=16384, proof=stack.identity(output / 'proof.json'),
            complete_artifact_manifest=stack.identity(output / 'artifacts.json'),
            controls_use_copied_images_with_refreshed_identities=True,
            meaningful_native_capacity_and_margin_controls=True)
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
    parser.add_argument('--capture-kind', choices=fault.CAPTURE_KINDS, default=fault.CAPTURE_KINDS[0])
    parser.add_argument('--stop-kind', choices=stack.STOP_KINDS, default=stack.STOP_KINDS[0])
    args = parser.parse_args()
    result = run_controls(args.runtime_report, args.output, capture_kind=args.capture_kind,
                          expected_stop_kind=args.stop_kind)
    print(json.dumps({key: result[key] for key in (
        'status', 'rejection_controls', 'initial_stack_bytes', 'fatal_transitive_bound_bytes',
        'maximum_stack_bytes', 'required_stack_bytes', 'reserved_stack_bytes',
        'qemu_boots', 'runtime_qualified')}))


if __name__ == '__main__':
    main()
