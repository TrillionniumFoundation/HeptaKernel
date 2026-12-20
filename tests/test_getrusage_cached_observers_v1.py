#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pure-source equivalence and invalidation checks; no native subjects."""
from __future__ import annotations
import argparse
import ast
import importlib
import json
import os
from pathlib import Path
import sys
import tempfile
import time
import unittest
if sys.flags.optimize or not __debug__:
    raise SystemExit('Observer equivalence requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/'tools'), str(ROOT/'tests')]
import hia_import_heads_cache_v1 as cache
import author_getrusage_cached_observers_v1 as generation
DETAILS = {}


def fresh_heads(raw, filename='<unknown>'):
    names = []
    for node in ast.walk(ast.parse(raw, filename=filename)):
        if isinstance(node, ast.Import):
            names.extend(alias.name.split('.')[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            names.append(node.module.split('.')[0])
    return tuple(names)


def strip_generation(value):
    if isinstance(value, dict):
        return {key: strip_generation(item) for key, item in value.items() if key != 'cached_observer'}
    if isinstance(value, list):
        return [strip_generation(item) for item in value]
    return value


class ImportCacheTests(unittest.TestCase):
    def setUp(self):
        cache.clear_cache()

    def test_import_semantics_and_equal_bytes(self):
        samples = [
            b'import alpha.beta as a, alpha.gamma, bravo\nfrom charlie.delta import x\n',
            b'from .relative import q\nfrom .. import r\nfrom absolute import value\n',
            b'"import ignored"\nif False:\n import still_seen.child\ndef fn():\n from nested.mod import name\n',
            '# coding: latin-1\n# caf\xe9\nimport encoded\n'.encode('latin-1'),
            b'from __future__ import annotations\nclass Example:\n import local\n',
        ]
        for index, raw in enumerate(samples):
            for filename in ('<unknown>', '/fixture/source.py'):
                path = Path('/fixture')/str(index)
                self.assertEqual(cache.import_heads(path, raw, filename=filename), fresh_heads(raw, filename))
                before = cache.statistics()['parses']
                self.assertEqual(cache.import_heads(path, bytes(bytearray(raw)), filename=filename), fresh_heads(raw, filename))
                self.assertEqual(cache.statistics()['parses'], before)
        self.assertEqual(cache.statistics()['hits'], 2*len(samples))

    def test_equal_size_equal_timestamp_change_and_syntax_error(self):
        with tempfile.TemporaryDirectory(prefix='hia-import-bytes-', dir='/dev/shm') as name:
            path = Path(name)/'sample.py';path.write_bytes(b'import alpha\n')
            stamp = path.stat()
            self.assertEqual(cache.import_heads(path, path.read_bytes()), ('alpha',))
            path.write_bytes(b'import bravo\n');os.utime(path, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
            self.assertEqual(path.stat().st_size, stamp.st_size)
            self.assertEqual(path.stat().st_mtime_ns, stamp.st_mtime_ns)
            self.assertEqual(cache.import_heads(path, path.read_bytes()), ('bravo',))
            path.write_bytes(b'import (bad)\n')
            for unused in range(2):
                with self.assertRaises(SyntaxError):cache.import_heads(path, path.read_bytes())
            path.write_bytes(b'import alpha\n')
            self.assertEqual(cache.import_heads(path, path.read_bytes()), ('alpha',))
            self.assertEqual(cache.statistics()['parses'], 5)

    def test_mutable_inputs_refused_and_bounded_eviction(self):
        with self.assertRaises(AssertionError):cache.import_heads('/fixture', bytearray(b'import alpha\n'))
        raw = b'import alpha\n'
        for index in range(cache.CAPACITY+9):
            self.assertEqual(cache.import_heads('/fixture/'+str(index), raw), ('alpha',))
        self.assertEqual(cache.statistics()['entries'], cache.CAPACITY)
        before = cache.statistics()['parses']
        self.assertEqual(cache.import_heads('/fixture/0', raw), ('alpha',))
        self.assertEqual(cache.statistics()['parses'], before+1)


class GeneratedObserverTests(unittest.TestCase):
    def test_exact_generation_and_unchanged_function_bodies(self):
        expected = generation.manifest(ROOT)
        self.assertEqual(json.loads((ROOT/generation.MANIFEST).read_bytes()), expected)
        for stem in generation.ORIGINALS:
            raw, entry = generation.render(ROOT, stem)
            self.assertEqual((ROOT/generation.generated_path(stem)).read_bytes(), raw)
            self.assertTrue(entry['exact_reverse_reconstruction'])
            self.assertGreater(len(entry['unchanged_functions']), 4)
            for filename in ('<unknown>', str(ROOT/generation.generated_path(stem))):
                self.assertEqual(cache.import_heads(ROOT/generation.generated_path(stem), raw, filename=filename), fresh_heads(raw, filename))
        DETAILS['generated_observers'] = len(expected['observers'])

    def test_complete_campaigns_and_bindings_unchanged(self):
        for family, count in (('mapped_copyout', 409), ('frame', 231)):
            original = importlib.import_module('test_task_getrusage_'+family)
            current = importlib.import_module('test_task_getrusage_'+family+'_cached_v1')
            self.assertEqual(original.campaign(), current.campaign())
            self.assertEqual(original.TOTAL, count);self.assertEqual(current.TOTAL, count)
            self.assertEqual(strip_generation(current.native.source_binding()), original.native.source_binding())
            self.assertNotEqual(current.SCHEMA, original.SCHEMA)
            self.assertNotEqual(current.native.SCHEMA, original.native.SCHEMA)
            self.assertIn('.cached-observers.v1', current.SCHEMA)
            DETAILS[family+'_complete_campaign_equal'] = count

    def test_real_closure_saved_bytes_and_fresh_critical_asts(self):
        for family, original_count in (('mapped_copyout', 97), ('frame', 107)):
            original = importlib.import_module('task_getrusage_'+family+'_build_support')
            current = importlib.import_module('task_getrusage_'+family+'_build_support_cached_v1')
            started = time.perf_counter();old_paths = set(original.source_paths())
            original_seconds = time.perf_counter()-started
            self.assertEqual(len(old_paths), original_count)
            selected = list(generation.ORIGINALS) if family == 'frame' else [name for name in generation.ORIGINALS if 'frame' not in name]
            expected_extra = {ROOT/name for name in generation.METADATA_PATHS}
            expected_extra.update(ROOT/generation.generated_path(name) for name in selected)
            cache.clear_cache();started = time.perf_counter();new_paths = set(current.source_paths())
            cold_seconds = time.perf_counter()-started;cold_stats = cache.statistics()
            self.assertEqual(new_paths, old_paths | expected_extra)
            started = time.perf_counter();self.assertEqual(set(current.source_paths()), new_paths)
            warm_seconds = time.perf_counter()-started;warm_stats = cache.statistics()
            self.assertEqual(warm_stats['parses'], cold_stats['parses'])
            self.assertGreater(warm_stats['hits'], cold_stats['hits'])
            for path in new_paths:
                if path.suffix == '.py':
                    raw = path.read_bytes()
                    self.assertEqual(cache.import_heads(path, raw), fresh_heads(raw))
            with tempfile.TemporaryDirectory(prefix='hia-observer-inputs-', dir='/dev/shm') as name:
                output = Path(name);rows = current.save_inputs(output)
                old_rows = {str(path.relative_to(ROOT)): rows[str(path.relative_to(ROOT))] for path in old_paths}
                original_check = original.verify_inputs(output, old_rows)
                started = time.perf_counter();current_check = current.verify_inputs(output, rows)
                checked_seconds = time.perf_counter()-started
                self.assertTrue(current_check['current_and_saved_equal'])
                self.assertEqual(current_check['source_count'], len(new_paths))
                self.assertEqual({key: current_check['critical_ast'][key] for key in original_check['critical_ast']}, original_check['critical_ast'])
                self.assertEqual(len(current_check['critical_ast']), 4)
                self.assertEqual(current.verify_inputs(output, rows), current_check)
                target = output/'inputs'/('tests/test_task_getrusage_'+family+'.py')
                saved = target.read_bytes();target.write_bytes(saved[:-1]+bytes([saved[-1]^1]))
                with self.assertRaises(AssertionError):current.verify_inputs(output, rows)
                target.write_bytes(saved);target.unlink()
                with self.assertRaises(FileNotFoundError):current.verify_inputs(output, rows)
                target.write_bytes(saved)
                self.assertEqual(current.verify_inputs(output, rows), current_check)
            DETAILS[family] = dict(original_inputs=len(old_paths), current_inputs=len(new_paths),
                added_inputs=sorted(str(p.relative_to(ROOT)) for p in expected_extra),
                original_closure_seconds=original_seconds, cached_cold_closure_seconds=cold_seconds,
                cached_warm_closure_seconds=warm_seconds, cached_verify_inputs_seconds=checked_seconds,
                cold_cache=cold_stats, warm_cache=warm_stats, original_critical_asts_preserved=True,
                added_fresh_critical_asts=2, saved_byte_change_and_missing_copy_rejected=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--report', type=Path)
    args = parser.parse_args();started = time.perf_counter()
    result = unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromModule(sys.modules[__name__]))
    report = dict(schema='heptakernel.getrusage-cached-observers-equivalence.v1',
        status='PASS' if result.wasSuccessful() else 'FAIL', tests=result.testsRun,
        failures=len(result.failures), errors=len(result.errors), details=DETAILS,
        elapsed_seconds=time.perf_counter()-started, native_subject_calls=0,
        linux_syscalls=0, guest_executions=0,
        test_source=generation.file_identity(ROOT, str(Path(__file__).resolve().relative_to(ROOT))),
        generation_manifest=generation.file_identity(ROOT, generation.MANIFEST))
    encoded = (json.dumps(report, indent=2, sort_keys=True)+'\n').encode()
    if args.report:
        args.report.parent.mkdir(parents=True, exist_ok=True);args.report.write_bytes(encoded)
    print(encoded.decode(), end='')
    raise SystemExit(0 if result.wasSuccessful() else 1)


if __name__ == '__main__':
    main()
