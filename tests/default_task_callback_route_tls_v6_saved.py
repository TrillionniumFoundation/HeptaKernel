#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Retain all original V6 saved gates and bind both admission receipts exactly.

This additive check reads saved bytes only. It neither loads a shared library
nor invokes a compiler, native subject, native admission gate or guest.
"""
from __future__ import annotations
import argparse, copy, json, sys
from pathlib import Path
if sys.flags.optimize or not __debug__: raise SystemExit('Saved route checks require assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]
import test_default_task_callback_route_tls_v6_host as host
import test_default_task_callback_route_boundary_v6 as boundary
native = host.native
identity, sha, elf = native.identity, native.sha, native.elf
SCHEMA = 'heptakernel.default-task-callback-route-tls-v6-saved.v1'


def gate_receipt(directory, receipt, compiler):
    directory = Path(directory)
    source = native.prelink.SOURCE.read_bytes()
    lock_raw = native.prelink.LOCK.read_bytes(); lock = json.loads(lock_raw)
    assert lock['schema'] == 'heptakernel.hia-tls-prelink-lock.v1'
    assert identity(compiler['path']) == compiler
    assert sha(source) == lock['source_sha256']
    assert compiler['sha256'] == lock['compiler_sha256']
    assert (directory / 'gate.hepta').read_bytes() == source
    obj = (directory / 'gate.o').read_bytes()
    assert sha(obj) == lock['object_sha256']
    assert (directory / 'gate.stdout').read_bytes() == obj
    assert not (directory / 'gate.stderr').read_bytes()
    original = elf(obj); shared_raw = (directory / 'gate.so').read_bytes(); shared = elf(shared_raw)
    text = original['sections']['.text']['data']
    assert shared['sections']['.text']['data'] == text
    assert sha(text) == lock['text_sha256']
    for parsed in (original, shared):
        assert not any(row['name'] and row['section'] == 0 for row in parsed['records'])
        assert not any(row['size'] for row in parsed['sections'].values() if row['type'] in (4, 9))
    expected = dict(source_sha256=sha(source), object_sha256=sha(obj),
        loaded_complete_text_sha256=sha(text), loaded_complete_text_unchanged=True,
        compiler_sha256=compiler['sha256'], undefined_symbols=[], lock_sha256=sha(lock_raw))
    assert receipt == expected, (receipt, expected)
    assert len((directory / 'gate-output.bin').read_bytes()) == lock['output_bytes']
    assert len((directory / 'gate-workspace.bin').read_bytes()) == lock['workspace_bytes']
    return dict(directory=str(directory), receipt=expected, shared=identity(directory / 'gate.so'),
        text_bytes=len(text), source=identity(native.prelink.SOURCE), lock=identity(native.prelink.LOCK),
        artifact_binding_only=True, new_native_gate_calls=0)


def strict_native(report):
    gates = [('route', Path(report['output']) / 'admission', report['gate']),
             ('prepare', Path(report['ordinary_tls_prepare']['output']) / 'admission',
              report['ordinary_tls_prepare']['gate'])]
    checks, controls = {}, []
    for name, directory, receipt in gates:
        checks[name] = gate_receipt(directory, receipt, report['core_compiler'])
        for key in sorted(receipt):
            changed = copy.deepcopy(receipt)
            changed[key] = False if key == 'loaded_complete_text_unchanged' else (
                ['unbound_symbol'] if key == 'undefined_symbols' else '0' * 64)
            refused = False
            try: gate_receipt(directory, changed, report['core_compiler'])
            except AssertionError: refused = True
            assert refused, (name, key)
            controls.append(dict(gate=name, field=key, rejected=True))
    assert len(controls) == 14
    return checks, controls


def check(native_path, host_path, boundary_path):
    native_id = identity(native_path)
    report = json.loads(Path(native_path).read_bytes())
    host_report = host.verify(json.loads(Path(host_path).read_bytes()))
    assert host_report['native_report'] == native_id
    boundary_report = boundary.verify(json.loads(Path(boundary_path).read_bytes()))
    assert boundary_report['route_native'] == native_id
    checks, controls = strict_native(report)
    return dict(schema=SCHEMA, status='PASS', native_report=native_id,
        host_report=identity(host_path), boundary_report=identity(boundary_path),
        checker=identity(Path(__file__)), native_builder=identity(Path(native.__file__)),
        host_checker=identity(Path(host.__file__)), boundary_checker=identity(Path(boundary.__file__)),
        original_native_host_boundary_gates_preserved=True, gates=checks, mutation_controls=controls,
        native_graph=report['admission'], prepare_graph=report['ordinary_tls_prepare']['admission'],
        host_calls_replayed=host_report['observations']['calls'],
        boundary_calls_replayed=boundary_report['observations']['actual_native_calls'],
        actual_new_compiler_invocations=0, actual_new_native_gate_calls=0,
        actual_new_subject_calls=0, actual_new_guest_executions=0,
        default_runtime_connected=False, full_linux_acceptance='HOLD')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('native-report', 'host-report', 'boundary-report', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    report = check(args.native_report, args.host_report, args.boundary_report)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    print(json.dumps(dict(status='PASS', host_calls_replayed=report['host_calls_replayed'],
        boundary_calls_replayed=report['boundary_calls_replayed'], rejected_gate_mutations=len(report['mutation_controls']),
        new_subject_calls=0, new_compiler_invocations=0, new_native_gate_calls=0, new_guest_executions=0), sort_keys=True))


if __name__ == '__main__': main()
