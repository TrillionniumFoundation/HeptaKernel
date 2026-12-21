"""Static transport controls against a verified saved runtime101 ELF pair."""
from __future__ import annotations

import argparse
import inspect
import json
from pathlib import Path
import struct
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Callback-dispatch image controls require assertions')

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import build_disk_init_runtime as runtime

SCHEMA = 'heptakernel.disk-init-callback-dispatch-image-binding.v1'
CONTROL_COUNT = 22
IMAGE_KEYS = ('linked', 'image')
BINDING_CODE = runtime.callback_dispatch_binding.__code__
VERIFIER = 'build_disk_init_runtime.verify_runtime'


class CampaignError(ValueError):
    pass


def require(condition, message):
    if not condition:
        raise CampaignError(message)


def write_json(path, value):
    with Path(path).open('x', encoding='utf-8') as stream:
        stream.write(json.dumps(value, indent=2, sort_keys=True) + '\n')


def source_paths():
    paths = {Path(__file__).resolve()}
    controls = ROOT / 'tests/test_disk_init_callback_dispatch_image_binding_controls.py'
    if controls.is_file():
        paths.add(controls)
    return paths


def rejection_line():
    lines, start = inspect.getsourcelines(runtime.callback_dispatch_binding)
    sites = [start + index for index, line in enumerate(lines)
             if line.strip() == 'assert native.disk.block.section_bytes_at(parsed,address,len(wanted))==wanted']
    require(len(sites) == 1 and runtime.callback_dispatch_binding.__code__ is BINDING_CODE,
            'production transport assertion identity changed')
    return sites[0]


def expected_rejection(error, line):
    trace = error.__traceback__
    if trace is None:
        return False
    while trace.tb_next is not None:
        trace = trace.tb_next
    return (type(error) is AssertionError and trace.tb_frame.f_code is BINDING_CODE
            and trace.tb_lineno == line)


def plan_controls(symbols, binding):
    fields = {
        'arguments': ('callback_dispatch_arguments_site', 'argument_bytes_hex', 30),
        'call': ('callback_dispatch_call_site', 'call_bytes_hex', 5),
        'action': ('callback_dispatch_action_site', 'action_bytes_hex', 6),
        'guard': ('callback_dispatch_action_return', 'status_guard_bytes_hex', 9),
        'reload': ('callback_finish_restore_frame_site', 'frame_restore_bytes_hex', 7),
        'restore': ('callback_finish_restore_return', 'epilogue_bytes_hex', 15),
    }
    raw = {name: bytes.fromhex(binding[key]) for name, (_, key, _) in fields.items()}
    require(all(len(raw[name]) == size for name, (_, _, size) in fields.items()),
            'saved transport field lengths differ from the frozen adapter')
    require(raw['arguments'][:6] == bytes.fromhex('49 89 c1 48 8b 3d')
            and raw['arguments'][10:15] == bytes.fromhex('be a0 00 00 00')
            and raw['arguments'][15:18] == bytes.fromhex('48 8d 15')
            and raw['arguments'][22:] == bytes.fromhex('b9 00 02 00 00 49 89 f8'),
            'saved six-word adapter shape changed')
    require(raw['call'][:1] == b'\xe8' and raw['action'][:5] == bytes.fromhex('48 83 f8 10 74')
            and raw['guard'][:5] == bytes.fromhex('48 85 c0 0f 85')
            and raw['reload'][:3] == bytes.fromhex('48 8b 05')
            and raw['restore'] == bytes.fromhex('48 83 c4 08 41 5f 41 5e 41 5d 41 5c 5d 5b c3'),
            'saved dispatch decision or original return shape changed')
    cases = []

    def add(name, field, offset, replacement, images=IMAGE_KEYS):
        before = raw[field][offset:offset + len(replacement)]
        address = symbols[fields[field][0]] + offset
        require(before and len(before) == len(replacement) and before != replacement,
                'control is empty, changes size, or is a no-op: ' + name)
        require(symbols['callback_dispatch_arguments_site'] <= address
                and address + len(before) <= symbols['callback_finish_return_end'],
                'control leaves the callback transport: ' + name)
        cases.append(dict(name=name, field=field, address=address,
                          before_hex=before.hex(), after_hex=replacement.hex(), images=list(images)))

    def displacement(field, offset, delta, width=4):
        before = raw[field][offset:offset + width]
        require(len(before) == width, 'missing original displacement')
        return (int.from_bytes(before, 'little', signed=True) + delta).to_bytes(width, 'little', signed=True)

    add('bridge-status-truncation', 'arguments', 0, bytes.fromhex('41 89 c1'))
    add('frame-root-displacement', 'arguments', 6, displacement('arguments', 6, 8))
    add('frame-length', 'arguments', 11, struct.pack('<I', 168))
    add('runtime-root-displacement', 'arguments', 18, displacement('arguments', 18, 8))
    add('runtime-length', 'arguments', 23, struct.pack('<I', 504))
    add('frame-scalar-truncation', 'arguments', 27, bytes.fromhex('41 89 f8'))
    add('frame-scalar-source', 'arguments', 27, bytes.fromhex('49 89 f0'))
    add('dispatcher-call-target', 'call', 1, struct.pack('<i',
        symbols[binding['provider_export']] - symbols['callback_dispatch_call_return']))
    add('terminal-action-width', 'action', 0, bytes.fromhex('90 83 f8 10'))
    add('terminal-action-value', 'action', 3, b'\x11')
    add('terminal-exit-target', 'action', 5, displacement('action', 5, 1, 1))
    add('refusal-status-width', 'guard', 0, bytes.fromhex('90 85 c0'))
    add('refusal-target', 'guard', 5, displacement('guard', 5, 1))
    add('frame-reload-root', 'reload', 3, displacement('reload', 3, 8))
    add('frame-reload-width', 'reload', 0, b'\x40')
    add('restore-alignment', 'restore', 3, b'\x10')
    add('restore-saved-register', 'restore', 4, bytes.fromhex('41 5e'))
    add('callback-ret', 'restore', 14, b'\x90')
    for original_name in ('bridge-status-truncation', 'terminal-action-width',
                          'refusal-status-width', 'frame-reload-width'):
        original = next(case for case in cases if case['name'] == original_name)
        cases.append(dict(original, name='elf32-only-' + original_name, images=['image']))
    require(len(cases) == len({case['name'] for case in cases}) == CONTROL_COUNT,
            'callback-dispatch control inventory changed')
    return cases


def mutate_text(raw, parsed, case):
    text = parsed['sections']['.text']
    before, after = bytes.fromhex(case['before_hex']), bytes.fromhex(case['after_hex'])
    require(before and len(before) == len(after) and before != after,
            'mutation must change one nonempty range without resizing it')
    require(text['type'] == 1 and text['flags'] & 6 == 6, 'mutation requires allocated executable text')
    offset = text['offset'] + case['address'] - text['address']
    require(text['offset'] <= offset and offset + len(before) <= text['offset'] + text['size']
            and text['offset'] + text['size'] <= len(raw), 'mutation exceeds file-backed text')
    require(raw[text['offset']:text['offset'] + text['size']] == text['data'],
            'ELF snapshot and parsed text disagree')
    require(raw[offset:offset + len(before)] == before, 'mutation does not match authenticated original bytes')
    changed = raw[:offset] + after + raw[offset + len(before):]
    require(len(changed) == len(raw) and changed != raw, 'mutation failed to preserve the image extent')
    return changed, offset


def copy_pair(directory, originals, parsed, case=None):
    directory.mkdir()
    paths, receipts, patches = [], {}, []
    for key, raw, image in zip(IMAGE_KEYS, originals, parsed, strict=True):
        changed = raw
        if case is not None and key in case['images']:
            changed, offset = mutate_text(raw, image, case)
            patches.append(dict(image=key, bits=image['bits'], file_offset=offset,
                                address=case['address'], before_hex=case['before_hex'],
                                after_hex=case['after_hex']))
        path = directory / (key + '.elf')
        with path.open('xb') as stream:
            stream.write(changed)
        require(path.read_bytes() == changed, 'copied image differs from the planned bytes')
        copied = runtime.elf(changed)
        require(copied['bits'] == image['bits'] and copied['symbols'] == image['symbols'],
                'transport mutation changed ELF encoding or symbol metadata')
        paths.append(path)
        receipts[key] = runtime.identity(path)
    if case is not None:
        require([patch['image'] for patch in patches] == case['images'], 'wrong image selection for control')
    return paths, receipts, patches


def reject_control(output, case, originals, parsed, symbols, line):
    directory = output / case['name']
    result = dict(name=case['name'], status='FAIL', mutation=case, static_only=True,
                  native_executions=0, changed_image_executions=0, guest_executions=0)
    try:
        paths, receipts, patches = copy_pair(directory, originals, parsed, case)
        result.update(images=receipts, patches=patches)
        try:
            runtime.callback_dispatch_binding(*paths, symbols)
        except AssertionError as error:
            if not expected_rejection(error, line):
                raise
            result.update(status='REJECT', exception='AssertionError',
                          rejection_function='build_disk_init_runtime.callback_dispatch_binding',
                          rejection_line=line, rejection_kind='exact-transport-byte-mismatch')
        else:
            raise CampaignError('production binding accepted changed transport: ' + case['name'])
        for key, path in zip(IMAGE_KEYS, paths, strict=True):
            require(runtime.identity(path) == receipts[key], 'copied control image changed during binding')
        return result
    except BaseException as error:
        result.update(status='FAIL', error=repr(error))
        raise
    finally:
        if directory.is_dir():
            write_json(directory / 'result.json', result)


def protect_inputs(built, report_receipt, campaign_sources):
    protected = {}

    def include(receipt):
        current = runtime.identity(receipt['path'])
        require(current == receipt, 'input receipt changed: ' + receipt['path'])
        name = current['path']
        require(name not in protected or protected[name] == current, 'conflicting protected input receipt')
        protected[name] = current

    include(report_receipt)
    for receipt in campaign_sources.values():
        include(receipt)
    for name, receipt in built['source_inputs'].items():
        relative = Path(name)
        path = (runtime.ROOT / relative).resolve()
        require(not relative.is_absolute() and path.is_relative_to(runtime.ROOT)
                and str(path.relative_to(runtime.ROOT)) == name
                and path == Path(receipt['path']), 'noncanonical runtime source receipt')
        include(receipt)
        retained = (Path(built['output']) / 'inputs' / relative).resolve()
        require(retained.is_relative_to(Path(built['output']).resolve()), 'retained source escaped runtime output')
        copied = runtime.identity(retained)
        require((copied['bytes'], copied['sha256']) == (receipt['bytes'], receipt['sha256']),
                'retained runtime source differs from its receipt')
        include(copied)
    for receipt in built['tools'].values():
        include(receipt)
    for key in ('linked', 'image', 'observer', 'linker'):
        include(built['executable'][key])
    paths, hashes = built['native']['object_paths'], built['native']['object_sha256']
    require(len(paths) == len(hashes) == len(set(paths)) == 101, 'original runtime101 object inventory changed')
    for path, digest in zip(paths, hashes, strict=True):
        receipt = runtime.identity(path)
        require(receipt['sha256'] == digest, 'original native object hash changed')
        include(receipt)
    return protected


def verify_protected_inputs(protected):
    for path, receipt in protected.items():
        require(runtime.identity(path) == receipt, 'original input changed during controls: ' + path)


def run(runtime_report, output):
    runtime_report, output = Path(runtime_report).resolve(), Path(output).resolve()
    require(not output.is_relative_to(ROOT), 'control output must be outside the frozen source tree')
    require(not runtime_report.is_relative_to(output), 'control output would contain the original report')
    require(not output.is_relative_to(runtime_report.parent),
            'control output must be outside the preserved runtime directory')
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status='FAIL', static_only=True, runtime_verifier=VERIFIER,
        planned_controls=CONTROL_COUNT, attempted_controls=0, rejected_controls=0, controls=[],
        positive_controls=0, original_runtime_verified=False, original_runtime_reverified=False,
        runtime_qualified=False, native_executions=0, privileged_host_executions=0,
        changed_image_executions=0, guest_executions=0, full_linux_acceptance='HOLD')
    try:
        sources = {str(path.relative_to(ROOT)): runtime.identity(path) for path in sorted(source_paths())}
        receipt = runtime.identity(runtime_report)
        report.update(runtime_report=receipt, source_inputs=sources)
        built = runtime.verify_runtime(runtime_report)
        require(built['status'] == 'BUILT' and built['native_linked_object_count'] ==
                built['native']['linked_object_count'] == 101, 'a completed runtime101 report is required')
        require(not output.is_relative_to(Path(built['output']).resolve()),
                'control output must be outside the preserved runtime directory')
        require(runtime.identity(runtime_report) == receipt, 'runtime report changed during authentication')
        report['original_runtime_verified'] = True
        protected = protect_inputs(built, receipt, sources)
        report['protected_inputs'] = protected
        paths = [Path(built['executable'][name]['path']) for name in IMAGE_KEYS]
        require(paths[0].resolve() != paths[1].resolve(), 'both final ELF encodings are required')
        originals = [path.read_bytes() for path in paths]
        parsed = [runtime.elf(raw) for raw in originals]
        require([image['bits'] for image in parsed] == [64, 32]
                and all(image['kind'] == 2 for image in parsed), 'expected final ELF64/ELF32 ET_EXEC pair')
        symbols = built['physical_binding']['symbols']
        baseline = runtime.callback_dispatch_binding(*paths, symbols)
        require(baseline == built['native_callback_dispatch_binding'],
                'production callback-dispatch binding differs from saved baseline')
        line = rejection_line()
        cases = plan_controls(symbols, baseline)
        for case in cases:
            for raw, image in zip(originals, parsed, strict=True):
                mutate_text(raw, image, case)
        report.update(baseline_binding=baseline, original_images={name: built['executable'][name] for name in IMAGE_KEYS},
                      baseline_matches_saved=True, positive_controls=1,
                      expected_rejection_function='build_disk_init_runtime.callback_dispatch_binding',
                      expected_rejection_line=line)
        copies, receipts, _ = copy_pair(output / 'baseline', originals, parsed)
        require(runtime.callback_dispatch_binding(*copies, symbols) == baseline,
                'unchanged copied ELF pair failed baseline transport binding')
        report.update(baseline_copies=receipts, baseline_copies_match_saved=True, positive_controls=2)
        for case in cases:
            report['active_control'] = case['name']
            report['attempted_controls'] += 1
            result = reject_control(output, case, originals, parsed, symbols, line)
            report['controls'].append(result)
            report['rejected_controls'] += 1
        require(report['attempted_controls'] == report['rejected_controls'] == CONTROL_COUNT
                and [case['name'] for case in cases] == [case['name'] for case in report['controls']],
                'incomplete callback-dispatch control campaign')
        verify_protected_inputs(protected)
        require(runtime.verify_runtime(runtime_report) == built, 'original runtime changed during final verification')
        verify_protected_inputs(protected)
        for pair in [report['baseline_copies'], *[case['images'] for case in report['controls']]]:
            for receipt in pair.values():
                require(runtime.identity(receipt['path']) == receipt, 'saved control image receipt changed')
        require(set(sources) == {str(path.relative_to(ROOT)) for path in source_paths()},
                'campaign source inventory changed')
        for path, raw in zip(paths, originals, strict=True):
            require(path.read_bytes() == raw, 'original ELF bytes changed during controls')
        report.pop('active_control', None)
        report.update(status='PASS', original_runtime_reverified=True, original_inputs_unchanged=True,
                      original_images_unchanged=True, all_hash_receipts_reread=True,
                      second_image_only_controls=sum(case['images'] == ['image'] for case in cases))
    except BaseException as error:
        report.update(status='FAIL', error=repr(error), error_type=type(error).__name__)
        raise
    finally:
        write_json(output / 'report.json', report)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--runtime-report', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    report = run(args.runtime_report, args.output)
    print(json.dumps({name: report[name] for name in (
        'status', 'positive_controls', 'planned_controls', 'attempted_controls',
        'rejected_controls', 'second_image_only_controls', 'native_executions', 'guest_executions')}))


if __name__ == '__main__':
    main()
