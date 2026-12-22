#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Requalify all default transport and stack proofs on an explicit 103-object image.

The command reexecutes the complete current-image verifier before its additional
proof. It may run host objdump, but performs no compilation, linking or guest
execution. It neither changes the default producer nor qualifies a Linux ABI.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Current transport verification requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import author_disk_init_path_stat_root_current_transport as author
import build_disk_init_runtime as original
import disk_init_path_stat_root_current_transport_bindings as bindings
import disk_init_path_stat_root_current_support as current
import check_disk_init_path_stat_root_callback_stack as callback_stack

require, same = current.require, current.same
read_receipt, identity, sha = current.read_receipt, current.identity, current.sha
read_json, integer = current.link.selection_owner._read_json, current.link.selection_owner._integer
write_json = current.write_json
SCHEMA = 'heptakernel.disk-init-path-stat-root-current-transport-proof.v1'
FALSE_CLAIMS = ('runtime_qualified', 'guest_qualified', 'default_runtime_integrated',
    'unified_mixed_profile_gate_claimed', 'ordinary_user_return_qualified',
    'irq_stack_qualified', 'nested_entry_qualified')
ZERO_COUNTS = ('compiler_invocations', 'linker_invocations', 'guest_executions',
               'native_executions', 'privileged_host_executions')


def source_paths():
    return (author.source_paths() | original.runtime_source_paths() |
            callback_stack.source_paths() | {Path(current.__file__).resolve()})


def sources(image_report=None):
    rows = {}
    for path in sorted(source_paths()):
        require(path.is_absolute() and path.is_relative_to(ROOT) and not path.is_symlink(),
                'Proof input is not an ordinary repository file')
        rows[str(path.relative_to(ROOT))] = identity(path)
    if image_report is not None:
        require(type(image_report.get('source_inputs')) is dict, 'Current image source inventory is missing')
        for name, row in image_report['source_inputs'].items():
            require(type(name) is str and type(row) is dict, 'Current source record differs')
            path = Path(row['path'])
            require(path.is_absolute() and str(path.resolve()) == row['path'] and
                    path.is_relative_to(ROOT) and not path.is_symlink() and
                    str(path.relative_to(ROOT)) == name, 'Current source path is not canonical')
            read_receipt(row)
            if name in rows:
                same(rows[name], row, 'Current and additional source identities conflict')
            rows[name] = row
    return dict(sorted(rows.items()))


def prove(image_report):
    """Bind actual bytes; complete original-owner verification is the CLI prerequisite."""
    derivation = author.check()
    require(image_report.get('schema') == current.SCHEMA and image_report.get('status') == 'LINKED',
            'Expected the explicit current linked-image report')
    integer(image_report.get('linked_object_count'), 103, 'native object count')
    executable = {name: image_report[name] for name in ('linked', 'image', 'executable_binding')}
    for name in ('linked', 'image'):
        read_receipt(executable[name])
    linked, image = (executable[name]['path'] for name in ('linked', 'image'))
    physical = original.physical_binding(linked)
    same(physical, image_report['static_proofs']['physical_binding'], 'Current physical binding differs')
    symbols = physical['symbols']
    expected_plan = author.binding_plan(author.ORIGINAL.read_bytes())
    same(list(bindings.BINDING_PLAN), list(expected_plan), 'Original transport plan differs')
    expected_calls = dict(original.CALLS)
    expected_calls['bridge'] = author.EXPORT
    same(bindings.CALLS, expected_calls, 'Explicit current call map differs')
    require(len(expected_calls) == 25 and original.CALLS['bridge'] != author.EXPORT,
            'Original call map was changed')
    rows = {}
    for field, name in expected_plan:
        owner = bindings if name in author.FUNCTIONS else original
        rows[field] = getattr(owner, name)(linked, image, symbols)
    require(len(rows['native_call_binding']) == 25, 'Observer call inventory differs')
    require(rows['native_call_binding']['bridge']['target_symbol'] == author.EXPORT and
            rows['native_callback_observe_binding']['next_native_export'] == author.EXPORT and
            rows['native_anonymous_binding']['frame_export'] == author.EXPORT,
            'The new bridge is not bound across all three transports')
    boot = original.boot_stack.prove(executable, symbols)
    same(boot, image_report['static_proofs']['boot_stack'], 'Complete boot stack proof differs')
    fault = original.fault_stack.prove(executable, physical, expected_capture_kind='hia-fault-publish-v1')
    require(fault['fatal_path_kind'] == 'hia-stop-start-v1', 'Original fatal path differs')
    syscall = current.syscall_stack.prove(executable, physical,
        expected_exit_kind='hia-exit-publish-v1', expected_callback_kind='hia-callback-observe-v1',
        callback_kind='native-dispatch')
    same(syscall, image_report['static_proofs']['syscall_stack'], 'Complete syscall stack proof differs')
    callback = callback_stack.prove(executable, physical)
    for name in ('linked', 'image'):
        read_receipt(executable[name])
    return dict(source_derivation=derivation, physical_binding=physical,
        resource_layout=original.resource_layout.binding(), bindings=rows,
        original_transport_bindings=29, retained_original_functions=26, derived_functions=3,
        observer_calls=25, boot_stack=boot, fault_stack=fault, syscall_stack=syscall,
        callback_stack=callback, all_four_stack_proofs_recomputed=True,
        original_101_object_gate_required=True, complete_current_image_verification_required=True,
        original_globals_mutated=False)


def check_envelope(report, path):
    require(report.get('schema') == SCHEMA and report.get('status') == 'PASS',
            'Expected a successful current transport report')
    output = Path(report['output'])
    require(output.is_absolute() and str(output.resolve()) == report['output'] and
            path.resolve() == output / 'report.json', 'Proof report path differs')
    for name in FALSE_CLAIMS:
        require(report.get(name) is False, 'Unsupported qualification claim: ' + name)
    for name in ZERO_COUNTS:
        integer(report.get(name), 0, name)
    for name in ('complete_current_image_verified', 'all_sources_and_inputs_reread'):
        require(report.get(name) is True, 'Missing proof prerequisite: ' + name)
    require(report.get('full_linux_acceptance') == 'HOLD', 'Linux acceptance differs')
    same(report['validator'], identity(__file__), 'Transport verifier changed')


def check_snapshots(report):
    raw = read_receipt(report['image_report'])
    observed = sources(read_json(raw))
    same(observed, report['source_inputs'], 'Complete proof source inventory differs')
    root = Path(report['output']) / 'inputs'
    expected = {'image-report.json'} | {'source/' + name for name in observed}
    found = {str(p.relative_to(root)) for p in root.rglob('*') if p.is_file() or p.is_symlink()}
    require(found == expected, 'Proof source snapshot inventory differs')
    for name, row in observed.items():
        snapshot = root / 'source' / name
        require(not snapshot.is_symlink() and snapshot.read_bytes() == read_receipt(row),
                'Complete proof source snapshot differs: ' + name)
    captured = root / 'image-report.json'
    require(not captured.is_symlink() and captured.read_bytes() == raw, 'Image report snapshot differs')
    return raw


def verify(path):
    path = Path(path).resolve()
    raw = path.read_bytes()
    report = read_json(raw)
    check_envelope(report, path)
    image_raw = check_snapshots(report)
    image = read_json(image_raw)
    current.verify(image)
    same(prove(image), report['proof'], 'Current transport or stack proof differs')
    require(check_snapshots(report) == image_raw, 'Proof inputs changed during saved verification')
    require(path.read_bytes() == raw, 'Transport report changed during saved verification')
    return report, current.link._receipt(path, raw)


def build(output, image_report):
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status='FAIL', output=str(output), validator=identity(__file__),
        full_linux_acceptance='HOLD', complete_current_image_verified=False,
        all_sources_and_inputs_reread=False, **dict.fromkeys(FALSE_CLAIMS, False),
        **dict.fromkeys(ZERO_COUNTS, 0))
    try:
        image_path = Path(image_report).resolve()
        image_raw = image_path.read_bytes()
        report['image_report'] = current.link._receipt(image_path, image_raw)
        image = read_json(image_raw)
        before = sources(image)
        inputs = output / 'inputs'
        inputs.mkdir()
        (inputs / 'image-report.json').write_bytes(image_raw)
        for name, row in before.items():
            target = inputs / 'source' / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(read_receipt(row))
        report['source_inputs'] = before
        current.verify(image)
        report['complete_current_image_verified'] = True
        report['proof'] = prove(image)
        require(check_snapshots(report) == image_raw, 'Image input changed during transport proof')
        report.update(status='PASS', all_sources_and_inputs_reread=True)
    except BaseException as error:
        report.update(status='FAIL', error=repr(error))
        raise
    finally:
        write_json(output / 'report.json', report)
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--image-report', type=Path)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--verify-only', type=Path)
    args = parser.parse_args(argv)
    if args.verify_only:
        require(args.image_report is None and args.output is None, 'Saved verification accepts no build arguments')
        report, receipt = verify(args.verify_only)
    else:
        require(args.image_report is not None and args.output is not None, 'Image report and fresh output are required')
        report = build(args.output, args.image_report)
        receipt = identity(Path(report['output']) / 'report.json')
    print(json.dumps(dict(status=report['status'], report=receipt,
        original_transport_bindings=report['proof']['original_transport_bindings'],
        observer_calls=report['proof']['observer_calls'], stack_proofs=4,
        guest_executions=0, compiler_invocations=0, default_runtime_integrated=False), sort_keys=True))


if __name__ == '__main__':
    main()
