#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Mutation checks for saved exec-acquisition readers; zero native call credit."""
import copy
import io
import json
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import disk_init_fault_controls_exec_acquire_trace as reader
import test_disk_init_exec_prepare as original_prepare
import test_disk_init_exec_fetch as original_fetch


class PrepareChecks(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.observer, _, _ = reader.observer_copy('prepare', original_prepare)
        cls.case = dict(label='controlled-test', image=cls.observer.images.authored_image(),
                        count=reader.MASK, control=(0, 0, 0x1234567887654321))
        cls.expected = reader.prepare_expected(cls.observer, 'controlled', cls.case, 27, True)

    def check(self, row):
        stream = io.BytesIO((json.dumps(row) + '\n').encode())
        trace = reader.PrepareTrace(stream)
        trace.write(json.dumps(self.expected) + '\n')
        trace.finish()

    def test_complete_expected_row(self):
        self.check(self.expected)

    def test_late_startup_byte(self):
        row = copy.deepcopy(self.expected)
        raw = bytearray.fromhex(row['after_hex'][2]); raw[-1] ^= 1
        row['after_hex'][2] = raw.hex()
        with self.assertRaises(ValueError):
            self.check(row)

    def test_late_image_byte(self):
        row = copy.deepcopy(self.expected)
        raw = bytearray.fromhex(row['after_hex'][0]); raw[-1] ^= 1
        row['after_hex'][0] = raw.hex()
        with self.assertRaises(ValueError):
            self.check(row)

    def test_result_boolean_not_integer(self):
        row = copy.deepcopy(self.expected); row['actual'] = False
        with self.assertRaises(ValueError):
            self.check(row)

    def test_short_postimage(self):
        row = copy.deepcopy(self.expected); row['after_hex'][1] = row['after_hex'][1][:-2]
        with self.assertRaises(ValueError):
            self.check(row)

    def test_wrong_import_order(self):
        row = copy.deepcopy(self.expected); row['instrumented_calls'].reverse()
        with self.assertRaises(ValueError):
            self.check(row)

    def test_wrong_declared_shape(self):
        row = copy.deepcopy(self.expected); row['declared_lengths'][1] -= 1
        with self.assertRaises(ValueError):
            self.check(row)

    def test_duplicate_record(self):
        line = json.dumps(self.expected) + '\n'
        trace = reader.PrepareTrace(io.BytesIO((line * 2).encode()))
        trace.write(line)
        with self.assertRaises(ValueError):
            trace.finish()

    def test_repeated_json_member(self):
        line = json.dumps(self.expected)
        trace = reader.PrepareTrace(io.BytesIO((line[:-1] + ',"status":"PASS"}\n').encode()))
        with self.assertRaises(ValueError):
            trace.write(line + '\n')

    def test_truncated_json_line(self):
        line = json.dumps(self.expected)
        trace = reader.PrepareTrace(io.BytesIO(line.encode()))
        with self.assertRaises(ValueError):
            trace.write(line + '\n')

    def test_full_original_catalog(self):
        observer, _, _ = reader.observer_copy('prepare', original_prepare)
        observer.invoke = lambda fn, case, index, library=None: reader.prepare_expected(observer, fn, case, index, library)
        rows, counters = [], dict(real_coordinator_calls=0, controlled_coordinator_calls=0)
        observer.replay_original_catalog('real', 'controlled', True, rows, counters, io.StringIO())
        self.assertEqual((len(rows), counters), (208, dict(real_coordinator_calls=118, controlled_coordinator_calls=90)))
        self.assertEqual(len({row['label'] for row in rows}), 208)


class FetchChecks(unittest.TestCase):
    def setUp(self):
        self.seed = bytes(range(32))
        self.name = 'shape-0-0'
        self.prefix = reader.hashlib.shake_256(self.seed + self.name.encode()).digest(256)
        self.work = self.prefix + bytes(256)
        self.image = b'\xa5' * reader.IMAGE
        self.imported = bytes(256)
        self.payload = struct.pack('<6Q', 0, 1, reader.WORK, reader.IMAGE, 256, reader.DISK) + \
            self.work + self.image + self.imported
        self.row = dict(index=0, name=self.name, status='PASS', provider='controlled-C-double', result=1,
            root_lengths=[0, reader.WORK, reader.IMAGE],
            complete_root_bytes_compared=reader.DISK + reader.WORK + reader.IMAGE,
            disk_sha256=reader.sha(bytes(reader.DISK)), context_before_sha256=reader.sha(self.work),
            context_after_sha256=reader.sha(self.work), image_after_sha256=reader.sha(self.image),
            observation_sha256=reader.sha(self.payload), observation_bytes=len(self.payload),
            import_trace_sha256=reader.sha(self.imported), input_prefix_hex=self.prefix.hex())

    def check(self, raw=None, row=None, extra=b''):
        trace = reader.FetchTrace(io.BytesIO((self.payload if raw is None else raw) + extra),
                                  {'cases': [self.row if row is None else row]}, self.seed)
        trace.run(self.name, 'controlled', bytes(reader.DISK), 1, self.work, self.image,
                  lengths=[0, reader.WORK, reader.IMAGE], config=(48, 0, 0, 48, 0), trace=self.imported)
        trace.finish()

    def test_complete_expected_payload(self):
        self.check()

    def test_late_image_corruption_with_recomputed_row_hash(self):
        raw = bytearray(self.payload); raw[48 + reader.WORK + reader.IMAGE - 1] ^= 1
        row = copy.deepcopy(self.row); row['observation_sha256'] = reader.sha(raw)
        row['image_after_sha256'] = reader.sha(raw[48 + reader.WORK:48 + reader.WORK + reader.IMAGE])
        with self.assertRaises(ValueError):
            self.check(raw=bytes(raw), row=row)

    def test_import_trace_corruption(self):
        raw = self.payload[:-1] + b'\1'
        with self.assertRaises(ValueError):
            self.check(raw=raw)

    def test_duplicate_record(self):
        with self.assertRaises(ValueError):
            self.check(extra=self.payload)

    def test_wrong_observation_index(self):
        raw = bytearray(self.payload); struct.pack_into('<Q', raw, 0, 1)
        with self.assertRaises(ValueError):
            self.check(raw=bytes(raw))

    def test_result_boolean_not_integer(self):
        row = copy.deepcopy(self.row); row['result'] = True
        with self.assertRaises(ValueError):
            self.check(row=row)

    def test_wrong_provider_credit(self):
        row = copy.deepcopy(self.row); row['provider'] = 'retained-native-HIA-parser'
        with self.assertRaises(ValueError):
            self.check(row=row)

    def test_truncated_payload(self):
        with self.assertRaises(ValueError):
            self.check(raw=self.payload[:-1])

    def test_wrong_input_seed(self):
        self.seed = bytes(reversed(range(32)))
        with self.assertRaises(ValueError):
            self.check()


class SourceChecks(unittest.TestCase):
    def test_all_fetch_globals_and_missing_hash_dependency(self):
        copied, _, _ = reader.observer_copy('fetch', original_fetch)
        copied.make_fixture = lambda *args: None
        copied.real_cases = lambda *args: ()
        reader.validate_globals(copied)
        del copied.sha
        with self.assertRaises(ValueError):
            reader.validate_globals(copied)

    def test_both_complete_original_catalogs(self):
        for kind, (relative, _) in reader.SOURCE_PINS.items():
            with self.subTest(kind=kind):
                raw = (ROOT / relative).read_bytes()
                _, contract = reader.observer_source(kind, raw)
                self.assertIs(contract['complete_original_catalog_ast_preserved'], True)
                with self.assertRaises(ValueError):
                    reader.observer_source(kind, raw.replace(b'for ', b'if ', 1))


if __name__ == '__main__':
    unittest.main()
