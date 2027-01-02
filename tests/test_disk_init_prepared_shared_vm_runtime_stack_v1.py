#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pure source/inventory controls for the reconstructed outer-stack revision.

The small dictionaries below are deliberately not ELF or native qualification
fixtures. Actual full-image proofs are separate CLI artifacts.
"""
from __future__ import annotations
import ast
import copy
import hashlib
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import author_disk_init_prepared_shared_vm_runtime_stack_v1 as author
import check_disk_init_prepared_shared_vm_runtime_stack_v1 as subject


def example():
    groups = [set(subject.FRAME_EXPORTS)]
    groups.extend({name} for name in subject.DISTINCT_PROVIDERS if name not in subject.FRAME_EXPORTS)
    names = set().union(*groups)
    extra = set().union(*subject.REQUIRED_EDGES.values()) - names
    groups.extend({name} for name in sorted(extra))
    rows, bound = [], []
    for index, names in enumerate(groups):
        base = 4096 + index * 256
        exports = {name: base + offset * 16 for offset, name in enumerate(sorted(names))}
        targets = set().union(*(subject.REQUIRED_EDGES.get(name, set()) for name in names))
        digest = hashlib.sha256(('raw-object-' + str(index)).encode()).hexdigest()
        path = '/tmp/heptakernel-pure-stack-control-' + str(index) + '.o'
        row = dict(path=path, object_sha256=digest, text_base=base, text_bytes=128,
                   original_text_sha256='1' * 64, loaded_text_sha256='2' * 64,
                   exports=exports, relocations=[dict(target=target) for target in sorted(targets)])
        rows.append(row)
        bound.append(dict(object=dict(path=path, sha256=digest, bytes=256),
                          **{key: copy.deepcopy(value) for key, value in row.items()
                             if key not in ('path', 'object_sha256')}))
    executable = dict(native_inventory=dict(selected_object_count=len(rows),
                      object_paths=[row['path'] for row in rows],
                      object_sha256=[row['object_sha256'] for row in rows]),
                      executable_binding=dict(images=[dict(bits=bits, native=copy.deepcopy(rows))
                                                      for bits in (64, 32)]))
    symbols = {name: dict(value=value, info=18, section=1)
               for row in rows for name, value in row['exports'].items()}
    symbols['halt_forever'] = dict(value=1024, info=16, section=1)
    images = [dict(sections={'.text': dict(index=1)}, symbols=copy.deepcopy(symbols)) for _ in range(2)]
    return executable, images, rows, bound


def sync_rows(executable, rows):
    for image in executable['executable_binding']['images']:
        image['native'] = copy.deepcopy(rows)


class PreparedOuterStackSourceControls(unittest.TestCase):
    def test_complete_pinned_derivation(self):
        result = author.check()
        self.assertTrue(result['complete_source_inverse'])
        self.assertFalse(result['historical_source_identity_restored'])
        self.assertEqual(result['source_revision'], 'reconstructed-after-executor-reset-v2')
        for name, digest in author.PINS.items():
            self.assertEqual(hashlib.sha256((ROOT / name).read_bytes()).hexdigest(), digest)

    def test_capture_and_return_functions_preserved(self):
        def functions(raw):
            return {node.name: ast.dump(node, include_attributes=False) for node in ast.parse(raw).body
                    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))}
        old = functions((ROOT / 'tools/check_disk_init_umask_runtime109_v1_stack.py').read_text())
        new = functions(author.STACK.read_text())
        self.assertEqual(set(old), set(new))
        for name in old.keys() - {'prove'}:
            self.assertEqual(old[name], new[name], name)
        old = functions((ROOT / 'tools/check_disk_init_umask_runtime109_v1_callback_stack.py').read_text())
        new = functions(author.CALLBACK.read_text())
        self.assertEqual(old, new)

    def test_derivation_refuses_ambiguous_or_noninvertible_edits(self):
        controls = [(b'old old', [('old', 'new', 1)]),
                    (b'old new', [('old', 'new', 1)]),
                    (b'old', [('old', 'old', 1)]),
                    (b'old', [('old', 'new', 0)]),
                    (b'old', [('absent', 'new', 1)])]
        for raw, plan in controls:
            with self.subTest(raw=raw, plan=plan), self.assertRaises(AssertionError):
                author.transform(raw, plan)

    def test_dynamic_complete_inventory_accepts(self):
        executable, images, rows, bound = example()
        before = copy.deepcopy((executable, images, rows, bound))
        result = subject.inventory(executable, images, rows, bound)
        self.assertEqual(result['selected_object_count'], len(rows))
        self.assertNotIn(len(rows), (109, 116, 120))
        self.assertTrue(result['all_selected_raw_objects_and_both_images_bound'])
        self.assertEqual((executable, images, rows, bound), before)

    def test_invalid_count_and_identity_rejected(self):
        for value in (True, 0, -1, 1.0, '16', 109, 120):
            executable, images, rows, bound = example()
            executable['native_inventory']['selected_object_count'] = value
            with self.subTest(value=value), self.assertRaises(AssertionError):
                subject.inventory(executable, images, rows, bound)
        changes = [lambda e: e['native_inventory']['object_paths'].__setitem__(0, 'relative.o'),
                   lambda e: e['native_inventory']['object_paths'].__setitem__(0, '/tmp/a/../b.o'),
                   lambda e: e['native_inventory']['object_paths'].__setitem__(0, e['native_inventory']['object_paths'][1]),
                   lambda e: e['native_inventory']['object_sha256'].__setitem__(0, e['native_inventory']['object_sha256'][1]),
                   lambda e: e['native_inventory']['object_sha256'].__setitem__(0, 'G' * 64),
                   lambda e: e['native_inventory'].__setitem__('unbound_extra', True)]
        for index, mutate in enumerate(changes):
            executable, images, rows, bound = example()
            mutate(executable)
            with self.subTest(index=index), self.assertRaises(AssertionError):
                subject.inventory(executable, images, rows, bound)

    def test_both_image_order_and_raw_identity_rejected(self):
        for index in range(9):
            executable, images, rows, bound = example()
            if index == 0:
                executable['executable_binding']['images'].pop()
            elif index == 1:
                executable['executable_binding']['images'][1]['bits'] = 64
            elif index == 2:
                executable['executable_binding']['images'][1]['native'].reverse()
            elif index == 3:
                rows.reverse(); sync_rows(executable, rows)
            elif index == 4:
                bound[0]['object']['sha256'] = 'f' * 64
            elif index == 5:
                bound[0]['object']['path'] = '/tmp/a-different-object.o'
            elif index == 6:
                bound[0]['object']['bytes'] = 0
            elif index == 7:
                bound[0]['loaded_text_sha256'] = 'f' * 64
            else:
                bound[0]['exports']['unexpected_owner'] = 4096
            with self.subTest(index=index), self.assertRaises(AssertionError):
                subject.inventory(executable, images, rows, bound)

    def test_unique_prepared_custody_rejected(self):
        for name in sorted(subject.FRAME_EXPORTS):
            executable, images, rows, bound = example()
            address = rows[0]['exports'].pop(name)
            bound[0]['exports'].pop(name)
            rows[1]['exports'][name] = address
            bound[1]['exports'][name] = address
            sync_rows(executable, rows)
            with self.subTest(split=name), self.assertRaises(AssertionError):
                subject.inventory(executable, images, rows, bound)
        for name in subject.DISTINCT_PROVIDERS:
            executable, images, rows, bound = example()
            index = next(i for i, row in enumerate(rows) if name in row['exports'])
            rows[index]['exports'].pop(name); bound[index]['exports'].pop(name)
            sync_rows(executable, rows)
            with self.subTest(missing=name), self.assertRaises(AssertionError):
                subject.inventory(executable, images, rows, bound)

    def test_required_dependency_and_complete_export_custody_rejected(self):
        for caller, targets in subject.REQUIRED_EDGES.items():
            for target in targets:
                executable, images, rows, bound = example()
                index = next(i for i, row in enumerate(rows) if caller in row['exports'])
                bound[index]['relocations'] = [row for row in bound[index]['relocations'] if row['target'] != target]
                with self.subTest(caller=caller, target=target), self.assertRaises(AssertionError):
                    subject.inventory(executable, images, rows, bound)
        for bits in (0, 1):
            executable, images, rows, bound = example()
            images[bits]['symbols']['untracked_native_owner'] = dict(value=8192, info=18, section=1)
            with self.subTest(image=bits), self.assertRaises(AssertionError):
                subject.inventory(executable, images, rows, bound)

    def test_obsolete_coordinator_and_combined_owner_duplicate_rejected(self):
        for name in ('native_disk_init_anon_start', 'native_disk_init_anon_init',
                     'native_disk_init_anon_syscall', 'native_disk_init_combined_ownership'):
            executable, images, rows, bound = example()
            rows[0]['exports'][name] = 4192
            bound[0]['exports'][name] = 4192
            sync_rows(executable, rows)
            with self.subTest(name=name), self.assertRaises(AssertionError):
                subject.inventory(executable, images, rows, bound)


if __name__ == '__main__':
    unittest.main()
