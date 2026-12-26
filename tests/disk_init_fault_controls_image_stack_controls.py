#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reject altered complete fault-control images and native inventories.

Verify the complete candidate and its original baseline first. Negative controls
change copied ELF images/bindings and refresh their ordinary hashes before the
independent fault proof. No changed image is executed.
"""
from __future__ import annotations
import argparse
import copy
import importlib.util
import json
from pathlib import Path
import struct
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Fault-controls image checks require assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
stack = fault = None  # Assigned only after the candidate configures its verified baseline.

SCHEMA = 'heptakernel.disk-init-fault-controls-image-stack-controls.v1'
def write_json(path, value):
    Path(path).write_text(json.dumps(value, indent=2, sort_keys=True) + '\n')


def raw_at(executable, address, size):
    parsed = stack.elf(Path(executable['linked']['path']).read_bytes())
    return fault.section_bytes(parsed, address, size)


def changed_images(output, name, executable, patches, *, both=True):
    directory = output / name
    directory.mkdir()
    changed = copy.deepcopy(executable)
    for index, key in enumerate(('linked', 'image')):
        raw = bytearray(Path(executable[key]['path']).read_bytes())
        section = stack.elf(raw)['sections']['.text']
        if both or index == 0:
            for address, before, after in patches:
                if len(before) != len(after) or before == after:
                    raise AssertionError('control must be an explicit same-size mutation')
                offset = section['offset'] + address - section['address']
                if not section['offset'] <= offset <= section['offset'] + section['size'] - len(before):
                    raise AssertionError('control patch outside loaded text')
                if raw[offset:offset + len(before)] != before:
                    raise AssertionError('control patch does not match original bytes')
                raw[offset:offset + len(after)] = after
        path = directory / (key + '.elf')
        path.write_bytes(raw)
        changed[key] = stack.identity(path)
        # These fresh hashes deliberately exercise semantic/graph/bound checks.
        for row in changed['executable_binding']['images'][index]['native']:
            offset = section['offset'] + row['text_base'] - section['address']
            size = row['text_bytes']
            if not section['offset'] <= offset <= section['offset'] + section['size'] - size:
                raise AssertionError('native control region outside loaded text')
            row['loaded_text_sha256'] = stack.sha(raw[offset:offset + size])
    write_json(directory / 'executable.json', changed)
    write_json(directory / 'patches.json', [dict(address=address, before=before.hex(), after=after.hex())
                                          for address, before, after in patches])
    return changed


def reject(output, name, executable, physical, *, patches=(), both=True,
           mutate_executable=None, mutate_physical=None, reason):
    changed = changed_images(output, name, executable, patches, both=both)
    binding = copy.deepcopy(physical)
    if mutate_executable:
        mutate_executable(changed)
    if mutate_physical:
        mutate_physical(binding)
    directory = output / name
    write_json(directory / 'physical-binding.json', binding)
    write_json(directory / 'executable.json', changed)
    try:
        fault.prove(changed, binding)
    except stack.ProofError as error:
        observed = str(error)
        expected = (reason,) if isinstance(reason, str) else tuple(reason)
        if not any(value in observed for value in expected):
            raise AssertionError((name, expected, observed)) from error
    else:
        raise AssertionError(('altered complete candidate was accepted', name))
    result = dict(name=name, status='REJECT', reason=observed,
        changed_image_executions=0, qemu_boots=0,
        image_identities_refreshed=True, native_loaded_hashes_refreshed=True,
        images={key: changed[key] for key in ('linked', 'image')},
        executable_binding=stack.identity(directory / 'executable.json'),
        physical_binding=stack.identity(directory / 'physical-binding.json'),
        patch_manifest=stack.identity(directory / 'patches.json'))
    write_json(directory / 'result.json', result)
    if json.loads((directory / 'result.json').read_bytes()) != result:
        raise AssertionError('control result readback changed')
    return result


def run_controls(runtime_report, output):
    global stack, fault
    import build_disk_init_fault_controls_runtime as runtime
    runtime_report, output = Path(runtime_report).resolve(), Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    result = dict(schema=SCHEMA, status='FAIL', output=str(output),
        altered_image_executions=0, qemu_boots=0, runtime_qualified=False,
        full_linux_acceptance='HOLD')
    try:
        before = runtime_report.read_bytes()
        verified = runtime.verify(runtime_report, rerun_stack=True, rerun_baseline=True)
        spec = importlib.util.spec_from_file_location('heptakernel_fault_controls_image_checker',
            ROOT / 'tools/check_disk_init_fault_controls_stack.py')
        fault = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(fault)
        stack = fault.boot_stack
        executable, physical = verified['executable'], verified['physical_binding']
        original_images = {key: Path(executable[key]['path']).read_bytes()
                           for key in ('linked', 'image')}
        paths = fault.source_paths() | {Path(__file__).resolve(), Path(runtime.__file__).resolve()}
        inputs = {str(path.resolve()): stack.identity(path) for path in sorted(paths)}
        baseline = fault.prove(executable, physical)
        if baseline['status'] != 'PASS':
            raise AssertionError('candidate must pass before mutation controls')
        write_json(output / 'proof.json', baseline)
        parts, controls = baseline['fatal_prefix']['parts'], []

        def patch(name, part, after):
            row = parts[part]
            controls.append(reject(output, name, executable, physical,
                patches=[(row['address'], bytes.fromhex(row['hex']), after)],
                reason='fatal capture prefix byte binding'))

        patch('full-width-result-required', 'capture_success_condition', bytes.fromhex('90 85 c0'))
        patch('refusal-must-skip-publication', 'refuse_to_stop', bytes.fromhex('eb 00'))

        def omit_helper(changed):
            removed = []
            for image in changed['executable_binding']['images']:
                rows = image['native']
                matched = [row for row in rows if fault.CONTROLS_EXPORT in row['exports']]
                if len(matched) != 1 or set(matched[0]['exports']) != {fault.CONTROLS_EXPORT}:
                    raise AssertionError('helper must be one separately bound object')
                removed.append(matched[0])
                rows.remove(matched[0])
            if removed[0] != removed[1]:
                raise AssertionError('baseline helper rows disagree')
        controls.append(reject(output, 'complete-helper-inventory-required', executable, physical,
            mutate_executable=omit_helper, reason='native export inventory is incomplete or changed'))

        def omit_label(binding):
            del binding['symbols']['fault_controls_refused']
        controls.append(reject(output, 'refusal-label-required', executable, physical,
            mutate_physical=omit_label, reason='missing HIA controls symbol in physical binding'))

        # Locate the private frame from the actual analyzed wrapper CALL.
        helper = baseline['native_controls_call']
        wrappers = [row for row in baseline['functions'] if row['mode'] == 'native'
                    and row['start'] == helper['target']]
        if len(wrappers) != 1 or len(wrappers[0]['calls']) != 1:
            raise AssertionError('unexpected qualified helper wrapper')
        internal = wrappers[0]['calls'][0]['target']
        prologue = raw_at(executable, internal, 11)
        if prologue[:7] != bytes.fromhex('55 48 89 e5 48 81 ec'):
            raise AssertionError('unexpected helper private prologue')
        prior = prologue[7:11]
        if struct.unpack('<I', prior)[0] != 1776:
            raise AssertionError('qualified helper private frame changed')
        mutation = [(internal + 7, prior, struct.pack('<I', 4096))]
        controls.append(reject(output, 'unchanged-stack-margin-required', executable, physical,
            patches=mutation, reason='fault stack lacks required transitive-bound margin'))
        controls.append(reject(output, 'both-loaded-helper-images-required', executable, physical,
            patches=mutation, both=False,
            reason=('fault image native rows differ', 'loaded sections differ')))

        if runtime_report.read_bytes() != before:
            raise AssertionError('original candidate report changed')
        for key, raw in original_images.items():
            if Path(executable[key]['path']).read_bytes() != raw:
                raise AssertionError('original candidate image changed')
        for name, receipt in inputs.items():
            if stack.identity(Path(name)) != receipt:
                raise AssertionError('control source changed: ' + name)
        result.update(status='PASS', candidate_report=stack.identity(runtime_report),
            complete_candidate_verified=True, original_baseline_verified=True,
            baseline_proof=stack.identity(output / 'proof.json'),
            baseline_maximum_stack_bytes=baseline['maximum_stack_bytes'],
            baseline_required_stack_bytes=baseline['required_stack_bytes'],
            baseline_controls_peak_bytes=baseline['controls_maximum_stack_bytes'],
            fixed_fault_stack_bytes=16384, controls=controls, rejected_controls=len(controls),
            source_inputs=inputs, source_identity_format='absolute-path-v1',
            source_roots=baseline['source_roots'], original_candidate_report_and_images_reread=True,
            all_control_inputs_reread=True,
            input_reread_scope='control sources, candidate report and original loaded images')
    except BaseException as error:
        result['error'] = repr(error)
        raise
    finally:
        write_json(output / 'report.json', result)
    if json.loads((output / 'report.json').read_bytes()) != result:
        raise AssertionError('controls report readback changed')
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--runtime-report', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    result = run_controls(args.runtime_report, args.output)
    print(json.dumps({key: result[key] for key in ('status', 'rejected_controls',
        'baseline_maximum_stack_bytes', 'baseline_required_stack_bytes',
        'baseline_controls_peak_bytes', 'altered_image_executions')}))


if __name__ == '__main__':
    main()
