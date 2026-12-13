#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read back the real arena build and reject altered layout/profile receipts.

This test executes no privileged native function and launches no guest.
Boundary behavior of native owners and actual high-root execution have their
own host/PC/Q35 campaigns.
"""
from __future__ import annotations
import argparse
import copy
import hashlib
import json
from pathlib import Path
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Resource-layout controls require Python assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import build_disk_init_runtime as runtime
import disk_init_resource_layout as layout


def identity(path):
    path = Path(path).resolve()
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def literal_controls():
    prefix = '  geometry:u64 = const() '
    assert layout.literal_edit_value(prefix + '{"value":4190208}') == (prefix, 4190208)
    rejected = []
    for label, text in (
        ('extra-key-after', '{"value":4190208,"other":1}'),
        ('extra-key-before', '{"other":1,"value":4190208}'),
        ('duplicate-same-value', '{"value":4190208,"value":4190208}'),
        ('duplicate-different-value', '{"value":1,"value":4190208}'),
        ('duplicate-escaped-key', '{"value":1,"\\u0076alue":4190208}'),
        ('trailing-comment', '{"value":4190208} # suffix'),
        ('trailing-object', '{"value":4190208}{"value":4190208}'),
        ('embedded-newline', '{"value":4190208}\n'),
        ('wrong-key', '{"other":4190208}'),
        ('missing-key', '{}'),
        ('boolean-value', '{"value":true}'),
        ('float-value', '{"value":4190208.0}'),
        ('nested-value', '{"value":{"value":4190208}}'),
        ('array-value', '{"value":[4190208]}'),
        ('null-value', '{"value":null}'),
    ):
        try:
            layout.literal_edit_value(prefix + text)
        except (AssertionError, ValueError, TypeError) as error:
            rejected.append(dict(name=label, result='REJECTED', exception=type(error).__name__))
        else:
            raise AssertionError('Malformed literal edit was accepted: ' + label)
    return rejected


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--runtime-report', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=False)
    report_path = args.output / 'report.json'
    result = dict(schema='heptakernel.disk-init-resource-layout-controls.v1', status='FAIL',
        runtime_qualified=False, privileged_host_executions=0, guest_executions=0,
        full_linux_acceptance='HOLD', controls=[])
    try:
        frozen_report = identity(args.runtime_report)
        original = json.loads(args.runtime_report.read_bytes())
        sources = {str(path.relative_to(ROOT)): identity(path) for path in
                   (Path(__file__).resolve(), Path(layout.__file__).resolve(), layout.ABI,
                    Path(runtime.__file__).resolve())}
        for name, row in sources.items():
            snapshot = args.output / 'inputs' / name
            snapshot.parent.mkdir(parents=True, exist_ok=True)
            snapshot.write_bytes(Path(row['path']).read_bytes())
        python = identity(sys.executable)
        # Positive verification in the same importing process attributes every
        # following rejection to the single changed receipt field.
        runtime.verify_runtime(original)
        result['literal_shape_controls'] = literal_controls()
        controls = [
            ('legacy-profile-in-arena', ('native', 'resource_profile', 'profile'), layout.LEGACY_PROFILE),
            ('old-dma-in-arena', ('native', 'resource_profile', 'dma'), 0x400000),
            ('old-setup-source-in-arena', ('native', 'resource_profile', 'terminals', 'setup', 'compile_input_sha256'),
             layout.terminal_binding(layout.LEGACY_PROFILE)['terminals']['setup']['compile_input_sha256']),
            ('mapped-window-is-not-kernel-limit', ('resource_layout', 'geometry', 'kernel_end_maximum'), 0x600000),
            ('wrong-predecessor-blob', ('resource_layout', 'source_adaptations', 'src/disk_init_syscall_gs.hepta', 'predecessor_git_blob_sha1'), '0' * 40),
        ]
        for label, fields, value in controls:
            edited = copy.deepcopy(original)
            target = edited
            for field in fields[:-1]:
                target = target[field]
            target[fields[-1]] = value
            try:
                runtime.verify_runtime(edited)
            except (AssertionError, ValueError, KeyError) as error:
                result['controls'].append(dict(name=label, changed_field=list(fields),
                    result='REJECTED', exception=type(error).__name__, message=str(error)[:256]))
            else:
                raise AssertionError('Altered resource receipt was accepted: ' + label)
        edited = copy.deepcopy(original)
        del edited['source_inputs']['compatibility/disk-init-resource-layout-abi.json']
        try:
            runtime.verify_runtime(edited)
        except (AssertionError, ValueError, KeyError) as error:
            result['controls'].append(dict(name='omitted-layout-source', result='REJECTED',
                exception=type(error).__name__, message=str(error)[:256]))
        else:
            raise AssertionError('Missing mandatory layout input was accepted')
        assert identity(args.runtime_report) == frozen_report
        assert identity(sys.executable) == python
        for name, row in sources.items():
            assert identity(row['path']) == row
            snapshot = args.output / 'inputs' / name
            observed = identity(snapshot)
            assert (observed['bytes'], observed['sha256']) == (row['bytes'], row['sha256'])
        proof = layout.binding()
        symbols = original['physical_binding']['symbols']
        active = {name: symbols[name] for name in
                  ('system_context', 'pml4', 'boot_stack', 'fault_stack', 'syscall_stack', 'irq_stack', 'user_context')}
        assert all(0x400000 <= value < symbols['__kernel_end'] <= layout.KERNEL_LIMIT for value in active.values())
        result.update(status='PASS', runtime_report=frozen_report, runtime_image=original['executable']['image'],
            source_inputs=sources, python=python, argv=[sys.executable, *sys.argv],
            source_adaptations=len(proof['source_adaptations']),
            literal_sites=sum(row['declared_literal_sites'] for row in proof['source_adaptations'].values()),
            linked_active_writable_roots=active, kernel_end=symbols['__kernel_end'],
            physical_runtime_execution_claimed=False, same_process_positive_readback=True,
            all_inputs_and_report_reread=True)
    except BaseException as error:
        result.update(status='FAIL', error=repr(error))
        raise
    finally:
        report_path.write_text(json.dumps(result, indent=2, sort_keys=True) + '\n')
    print(json.dumps(dict(status=result['status'], rejected_controls=len(result['controls']),
                         source_adaptations=result['source_adaptations'], literal_sites=result['literal_sites'])))


if __name__ == '__main__':
    main()
