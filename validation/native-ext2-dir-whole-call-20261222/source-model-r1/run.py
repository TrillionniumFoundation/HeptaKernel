#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reproduce the source/model receipt; this launches no native or guest code."""
from __future__ import annotations
import contextlib
from datetime import datetime, timezone
import hashlib
import io
import json
from pathlib import Path
import sys
import time
import unittest

OUTPUT = Path(__file__).resolve().parent
ROOT = OUTPUT.parents[2]
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]
import test_ext2_dir_whole_call as tests

def digest(path):
    raw = path.read_bytes()
    return dict(path=str(path.relative_to(ROOT)), bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())

def inputs():
    paths = set(tests.model.source_paths())
    paths.update([tests.author.SOURCE, tests.author.ABI, tests.author.BASE,
        ROOT / 'tools/author_ext2_dir_owned_copyout.py', Path(__file__).resolve()])
    for module in tuple(sys.modules.values()):
        name = getattr(module, '__file__', None)
        if name:
            path = Path(name).resolve()
            if path.is_relative_to(ROOT) and path.is_file():
                paths.add(path)
    return sorted(paths)

def main():
    paths = inputs()
    before = [digest(path) for path in paths]
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(tests.WholeCallTests)
    names = [case.id() for case in suite]
    stdout, stderr = io.StringIO(), io.StringIO()
    started = datetime.now(timezone.utc).isoformat()
    timer = time.monotonic()
    with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
        result = unittest.TextTestRunner(stream=stderr, verbosity=2).run(suite)
    elapsed = time.monotonic() - timer
    after = [digest(path) for path in paths]
    report = dict(schema='heptakernel.whole-call-source-model.v1',
        started_utc=started, finished_utc=datetime.now(timezone.utc).isoformat(), elapsed_seconds=elapsed,
        command=['python3', '-B', str(Path(__file__).relative_to(ROOT))],
        status='PASS' if result.wasSuccessful() and before == after else 'FAIL',
        source_identity_unchanged=before == after, source_inputs_before=before, source_inputs_after=after,
        tests=names, tests_run=result.testsRun, failures=len(result.failures), errors=len(result.errors),
        source_entries=tests.WholeCallTests.source_entries,
        source_steps=tests.WholeCallTests.source_steps, compared_bytes=tests.WholeCallTests.compared_bytes,
        source_mutation_controls=tests.WholeCallTests.source_mutation_controls,
        complete_returned_roots_and_physical_pages_compared=True,
        external_imports_modeled=['native_ext2_dir_owned_field_plan_v2',
            'native_disk_init_usercopy_plan', 'native_disk_init_usercopy'],
        native_calls=0, guest_boots=0, default_runtime_integrated=False,
        scope='Finite source execution with independent imported-provider models; no native or guest qualification.')
    (OUTPUT / 'stdout.log').write_text(stdout.getvalue())
    (OUTPUT / 'stderr.log').write_text(stderr.getvalue())
    (OUTPUT / 'report.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    print(json.dumps({key: report[key] for key in ('status', 'tests_run', 'source_entries',
        'source_steps', 'compared_bytes', 'source_mutation_controls', 'source_identity_unchanged',
        'native_calls', 'guest_boots', 'elapsed_seconds')}, sort_keys=True))
    return 0 if report['status'] == 'PASS' else 1

if __name__ == '__main__':
    raise SystemExit(main())
