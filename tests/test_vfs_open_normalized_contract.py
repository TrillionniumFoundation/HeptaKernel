#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Offline exact-source and retained-object rejection controls; no native credit."""
import copy
import json
from pathlib import Path
import sys
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import author_x86_vfs_open_normalized as author
from vfs_open_normalized_build_support import donor_objects, identity


def refused(action):
    try:
        action()
    except (AssertionError, ValueError):
        return
    raise AssertionError('tampered input was admitted')


def main():
    contract = author.check()
    retained = contract['source_derivation']['unchanged_functions']
    assert len(retained) == 24
    assert contract['runtime_default_selected'] is False
    assert contract['guest_qualified'] is False
    saved = {name: getattr(author, name) for name in ('ROOT', 'PREDECESSOR', 'SOURCE', 'ABI')}
    source_controls = 0
    with tempfile.TemporaryDirectory(prefix='hia-normalized-contract-') as directory:
        temporary = Path(directory)
        try:
            author.ROOT = temporary
            for name in ('PREDECESSOR', 'SOURCE', 'ABI'):
                destination = temporary / saved[name].relative_to(ROOT)
                destination.parent.mkdir(parents=True, exist_ok=True)
                destination.write_bytes(saved[name].read_bytes())
                setattr(author, name, destination)
            assert author.check() == contract
            for name in ('PREDECESSOR', 'SOURCE', 'ABI'):
                path = getattr(author, name); original = path.read_bytes()
                path.write_bytes(original + b' ')
                refused(author.check); source_controls += 1
                path.write_bytes(original)
        finally:
            for name, value in saved.items(): setattr(author, name, value)
        obj = temporary / 'object.o'; obj.write_bytes(b'fixture bytes, no native execution')
        row = identity(obj)
        graph = dict(prelink=dict(code=0, objects=1, admitted_object_sha256=[row['sha256']]),
                     object_paths=[str(obj)], object_sha256=[row['sha256']])
        report = dict(status='PASS', object_inputs=[row], graph=graph)
        for variant in (report, dict(status='PASS', ordinary_graph=graph), dict(status='PASS', **graph)):
            observed, _ = donor_objects(variant)
            assert observed == [row]
        controls = []
        for name in ('object-hash', 'prelink-hash', 'prelink-failed', 'object-count', 'wrong-size'):
            changed = copy.deepcopy(report)
            if name == 'object-hash': changed['object_inputs'][0]['sha256'] = '0' * 64
            if name == 'prelink-hash': changed['graph']['prelink']['admitted_object_sha256'][0] = '0' * 64
            if name == 'prelink-failed': changed['graph']['prelink']['code'] = 1
            if name == 'object-count': changed['graph']['prelink']['objects'] = 2
            if name == 'wrong-size': changed['object_inputs'][0]['bytes'] += 1
            refused(lambda: donor_objects(changed)); controls.append(name)
        obj.write_bytes(obj.read_bytes() + b'changed')
        refused(lambda: donor_objects(report)); controls.append('actual-object-drift')
    assert author.check() == contract
    optimized_controls = []
    for path in ('tests/vfs_open_normalized_build_support.py',
                 'tests/test_vfs_open_normalized.py',
                 'tests/test_vfs_open_normalized_contract.py'):
        for optimize in ('-O', '-OO'):
            process = subprocess.run([sys.executable, '-I', '-S', '-B', optimize,
                str(ROOT / path), '--help'], capture_output=True, text=True, timeout=10)
            if process.returncode == 0 or 'requires assertions' not in process.stderr:
                raise AssertionError((path, optimize, process.returncode, process.stderr))
            optimized_controls.append([path, optimize])
    print(json.dumps(dict(status='PASS', source_sha256=contract['source_sha256'],
        retained_functions=len(retained), source_tamper_controls=source_controls,
        donor_tamper_controls=controls, optimized_entry_controls=optimized_controls, native_calls=0, guest_executions=0)))


if __name__ == '__main__':
    main()
