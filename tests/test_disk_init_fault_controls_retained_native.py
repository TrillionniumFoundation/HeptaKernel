#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Controls for saved native evidence; fixtures execute no native component."""
from __future__ import annotations
import copy
import gzip
import hashlib
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import disk_init_fault_controls_retained_native_support as retained
import test_disk_init_callback_observe as oracle
import test_disk_init_callback_observe_transport as transport
import test_disk_init_exit_publish as exit_publish
import test_disk_init_exit_publish_transport as exit_transport
import test_disk_init_fault_publish_transport as fault_transport
import test_disk_init_paging_start as paging
import test_disk_init_anon_start as anonymous


def fixture():
    rows = []
    for frame in transport.FRAMES:
        for count in transport.COUNTS:
            runtime = bytearray(bytes(range(256)) * 2)
            struct.pack_into('<Q', runtime, 32, count)
            before = [bytes(runtime), b'initial!']
            for repeat in (0, 1):
                rsp = 0x7fff0010 + 16 * len(rows)
                status, after = oracle.prediction(before, oracle.SIZES, frame, rsp)
                rows.append(dict(frame=frame, initial_count=count, repeat=repeat,
                    expected_callback_rsp=rsp, returned=status,
                    before_runtime=before[0].hex(), before_slot=before[1].hex(),
                    after_runtime=after[0].hex(), after_slot=after[1].hex()))
                before = after
    return rows


class CallbackReadbackControls(unittest.TestCase):
    def observe(self, rows):
        return retained.callback_transport(rows, transport.FRAMES, transport.COUNTS)

    def test_complete_legacy_prediction_and_count_wrap(self):
        rows = fixture()
        result = self.observe(rows)
        self.assertEqual(result['calls_reread'], 96)
        self.assertEqual(result['payload_bytes_replayed'], 96 * 520)
        self.assertEqual(result['guard_bytes_replayed'], 0)
        self.assertFalse(result['random_seed_reconstructed'])
        self.assertEqual(result['extra_native_executions'], 0)
        self.assertEqual(struct.unpack_from('<Q', bytes.fromhex(rows[6]['after_runtime']), 32)[0], 0)
        self.assertEqual(struct.unpack_from('<Q', bytes.fromhex(rows[7]['after_runtime']), 32)[0], 1)

    def test_missing_duplicate_and_reordered_cases_refused(self):
        for changed in (fixture()[:-1], fixture() + fixture()[-1:], list(reversed(fixture()))):
            with self.assertRaisesRegex(ValueError, 'inventory|ordering'):
                self.observe(changed)
        changed = fixture()
        changed[1] = copy.deepcopy(changed[0])
        with self.assertRaisesRegex(ValueError, 'ordering'):
            self.observe(changed)

    def test_every_output_payload_byte_is_bound(self):
        original = fixture()
        for field, size in (('after_runtime', 512), ('after_slot', 8)):
            for position in range(size):
                changed = copy.deepcopy(original)
                payload = bytearray.fromhex(changed[0][field])
                payload[position] ^= 1
                changed[0][field] = payload.hex()
                with self.subTest(field=field, byte=position), self.assertRaisesRegex(ValueError, 'full payload'):
                    self.observe(changed)

    def test_scalar_width_alignment_and_initial_count_controls(self):
        for key, value in (('returned', 1 << 32), ('frame', 1 << 64), ('repeat', True),
                           ('expected_callback_rsp', 0), ('expected_callback_rsp', 3),
                           ('expected_callback_rsp', 1 << 64)):
            changed = fixture()
            changed[0][key] = value
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                self.observe(changed)
        changed = fixture()
        raw = bytearray.fromhex(changed[0]['before_runtime'])
        struct.pack_into('<Q', raw, 32, 1)
        changed[0]['before_runtime'] = raw.hex()
        with self.assertRaisesRegex(ValueError, 'initial count'):
            self.observe(changed)

    def test_reused_allocation_and_root_extents_are_bound(self):
        for field in ('before_runtime', 'before_slot'):
            changed = fixture()
            raw = bytearray.fromhex(changed[1][field])
            raw[-1] ^= 1
            changed[1][field] = raw.hex()
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, 'reused allocation'):
                self.observe(changed)
        changed = fixture()
        changed[0]['before_slot'] += '00'
        with self.assertRaisesRegex(ValueError, 'extent'):
            self.observe(changed)

    def test_domain_and_hidden_fields_cannot_expand_scope(self):
        with self.assertRaisesRegex(ValueError, 'domain'):
            retained.callback_transport(fixture(), transport.FRAMES[:-1], transport.COUNTS)
        changed = fixture()
        changed[0]['guest_executions'] = 1
        with self.assertRaisesRegex(ValueError, 'ordering'):
            self.observe(changed)


class RetainedReceiptControls(unittest.TestCase):
    def test_empty_traces_cannot_reuse_original_nonclosed_readers(self):
        with tempfile.TemporaryDirectory() as temporary:
            trace = Path(temporary) / 'empty.jsonl.gz'
            trace.write_bytes(gzip.compress(b''))
            for module in (paging, anonymous):
                saved = module.verify_saved(trace)
                self.assertEqual(saved['native_calls_added'], 0)
                with self.subTest(module=module.__name__), self.assertRaisesRegex(ValueError, 'closed case totals'):
                    retained.primary_scope(Path(module.__file__).name, saved)

    def test_publication_catalog_cannot_drop_or_duplicate_obligations(self):
        for module in (oracle, exit_publish):
            names = (['original-' + kind for kind in oracle.ORDER_KINDS] if module is oracle else
                     ['original-process-number-read', 'original-runtime-number-write'])
            controls = [item[0] for item in module.order_controls()]
            report = dict(publication_probes=[{'name': name} for name in names],
                compiled_order_controls=[{'name': name, 'probe': {'name': name}} for name in controls],
                publication_probe_readback=[], protected_trace={}, protected_shapes={}, protected_attempts={}, seed={})
            retained.publication_catalog(module, report)
            for key in ('publication_probes', 'compiled_order_controls', 'protected_shapes', 'protected_attempts'):
                changed = copy.deepcopy(report)
                del changed[key]
                with self.subTest(module=module.__name__, key=key), self.assertRaisesRegex(ValueError, 'missing'):
                    retained.publication_catalog(module, changed)
            changed = copy.deepcopy(report)
            changed['publication_probes'][-1] = changed['publication_probes'][0]
            with self.assertRaisesRegex(ValueError, 'catalog'):
                retained.publication_catalog(module, changed)

    def test_original_make_roles_reject_provider_changes_and_hidden_recipe_overrides(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / 'tools').mkdir()
            (root / 'tools/disk_init_runtime.mk').write_bytes((ROOT / 'tools/disk_init_runtime.mk').read_bytes())
            selection = dict(original_root=str(root), runtime_selection={'baseline_report': {'path': '/retained/baseline.json'}})
            target = 'test-native-disk-init-callback-observe'
            output = root / 'output'
            argv = ['/usr/bin/make', '-j1', '--no-print-directory', target, 'PYTHON=/usr/bin/python3',
                    'DISK_INIT_RUNTIME_PROFILE=frozen-open', 'DISK_INIT_RUNTIME_REPORT=/retained/baseline.json',
                    'DISK_INIT_CALLBACK_OBSERVE_TEST_OUTPUT=' + str(output)]
            self.assertTrue(retained.command_binding(argv, target, selection, output)['original_recipe_identical'])
            for extra in ('PYTHON=/another/python', 'SHELL=/unrelated/shell', 'disk_init_runtime_consumer=/override',
                          'FAKE_OUTPUT=relative', 'MAKEFLAGS=/override'):
                with self.subTest(extra=extra), self.assertRaises(ValueError):
                    retained.command_binding(argv + [extra], target, selection, output)
            changed = argv.copy()
            changed[-2] = 'DISK_INIT_RUNTIME_REPORT=/candidate/report.json'
            with self.assertRaisesRegex(ValueError, 'runtime'):
                retained.command_binding(changed, target, selection, output)

    def test_all_nested_file_identities_are_reread(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / 'raw.trace'
            path.write_bytes(b'original retained evidence')
            receipt = retained.identity(path)
            tree = {'first': [receipt], 'second': {'file': dict(receipt, role='trace')}}
            self.assertEqual(retained.receipts(tree), {str(path): receipt})
            path.write_bytes(b'changed retained evidence')
            with self.assertRaisesRegex(ValueError, 'changed'):
                retained.receipts(tree)

    def test_protected_shape_attempts_and_child_output_are_complete(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            cases = [dict(lengths=list(lengths), frame=oracle.MASK,
                          callback_rsp=1 << 63, result=oracle.MASK - 21) for lengths in oracle.shape_cases()]
            saved = dict(status='PASS', native_calls=19, cases=cases,
                         all_payload_pointers_inaccessible=True, aliased_valid_roots_qualified=False)
            child, trace, journal = (root / name for name in
                                    ('protected-child.stdout', 'protected-shapes.json', 'protected-attempts.jsonl'))
            child.write_text(json.dumps(saved))
            trace.write_text(json.dumps(saved))
            attempts = []
            for row in cases:
                attempts += [dict({key: row[key] for key in ('lengths', 'frame', 'callback_rsp')}, stage='before_call'),
                             dict(row, stage='returned')]
            journal.write_text('\n'.join(json.dumps(row) for row in attempts) + '\n')
            report = dict(protected_trace=retained.identity(trace), protected_shapes=saved,
                          protected_attempts=retained.identity(journal))
            self.assertEqual(retained.protected_replay(oracle, report)['journal_rows_reread'], 38)
            journal.write_text('\n'.join(json.dumps(row) for row in attempts[:-1]) + '\n')
            report['protected_attempts'] = retained.identity(journal)
            with self.assertRaisesRegex(ValueError, 'attempt inventory'):
                retained.protected_replay(oracle, report)


class ClosedTransportControls(unittest.TestCase):
    def fixture(self, module):
        seed = bytes(range(32))
        rows = [dict(kind='transport', case=case[0]) for case in module.cases(seed)]
        rows.extend(dict(kind='transport', case=dict(replay_of=index)) for index in (0, 8, 80, 211))
        if module is exit_transport:
            shapes = module.refusal_shapes()
        else:
            shapes = []
            for position, size in enumerate(module.SIZES):
                for extent in (0, size - 1, size + 1, size + 8):
                    lengths = list(module.SIZES); lengths[position] = extent
                    shapes.append(tuple(lengths))
            shapes.extend(((207, 255, 511), (216, 264, 520), (0, 0, 0)))
        for index, lengths in enumerate(shapes):
            before = []
            for root, (size, declared) in enumerate(zip(module.SIZES, lengths, strict=True)):
                payload = hashlib.shake_256(seed + b'refusal' + struct.pack('<QQ', index, root)).digest(max(size, declared))
                before.append((module.GUARD + payload + module.GUARD).hex())
            rows.append(dict(kind='shape-refusal', declared=list(lengths), before=before,
                             after=list(before), returned=retained.MASK - 21))
        return dict(seed=seed.hex(), calls=rows)

    def test_complete_case_order_and_distinct_refusal_catalogs(self):
        for module, count in ((exit_transport, 11), (fault_transport, 15)):
            saved = self.fixture(module)
            result = retained.transport_catalog(module, saved)
            self.assertEqual(result['exact_refusal_shapes'], count)
            self.assertEqual(result['ordinary_case_catalog'], 212)
            self.assertEqual(result['reused_outputs'], 4)
            self.assertEqual(result['extra_native_executions'], 0)
            for index, replacement in ((0, saved['calls'][1]), (215, saved['calls'][214]),
                                       (217, saved['calls'][216])):
                changed = copy.deepcopy(saved); changed['calls'][index] = copy.deepcopy(replacement)
                with self.subTest(module=module.__name__, index=index), self.assertRaisesRegex(ValueError, 'catalog'):
                    retained.transport_catalog(module, changed)
            changed = copy.deepcopy(saved); changed['calls'].pop()
            with self.assertRaisesRegex(ValueError, 'catalog'):
                retained.transport_catalog(module, changed)

    def test_refusal_guards_and_entire_seeded_payload_are_replayed(self):
        for module in (exit_transport, fault_transport):
            saved = self.fixture(module)
            for root, size in enumerate(module.SIZES):
                for position in (0, len(module.GUARD), len(module.GUARD) + size - 1,
                                 len(module.GUARD) * 2 + size - 1):
                    changed = copy.deepcopy(saved)
                    for field in ('before', 'after'):
                        payload = bytearray.fromhex(changed['calls'][216][field][root])
                        payload[position] ^= 1
                        changed['calls'][216][field][root] = payload.hex()
                    with self.subTest(module=module.__name__, root=root, position=position), self.assertRaisesRegex(ValueError, 'seeded payload'):
                        retained.transport_catalog(module, changed)


if __name__ == '__main__':
    unittest.main(verbosity=2)
