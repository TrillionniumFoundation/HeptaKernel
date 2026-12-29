#!/usr/bin/env python3
"""Reject corrupted casefold evidence while forbidding fresh native execution."""
from __future__ import annotations

import argparse
import copy
import gzip
import json
from pathlib import Path
import shutil
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_linux_string_casefold_v1_native as subject


class CasefoldReplay(unittest.TestCase):
    report = None

    def setUp(self):
        built = json.loads(Path(self.report['build_report']['path']).read_bytes())
        decoder = built['decoder']['path']
        real_run = subject.subprocess.run
        def inspect_only(argv, *args, **kwargs):
            if list(argv[:6]) != [decoder, '-D', '-z', '-w', '-b', 'binary']:
                raise AssertionError('Replay attempted an execution other than ELF disassembly')
            return real_run(argv, *args, **kwargs)
        for guard in (
            patch.object(subject.ctypes, 'CDLL', side_effect=AssertionError('Replay loaded a library')),
            patch.object(subject.native, 'Loaded', side_effect=AssertionError('Replay loaded native code')),
            patch.object(subject.native, 'build', side_effect=AssertionError('Replay compiled native code')),
            patch.object(subject.subprocess, 'run', side_effect=inspect_only),
        ):
            guard.start()
            self.addCleanup(guard.stop)

    def reject(self, edit, message):
        report = copy.deepcopy(self.report)
        edit(report)
        with self.assertRaisesRegex(ValueError, message):
            subject.verify_report(report)

    def test_original(self):
        result = subject.verify_report(copy.deepcopy(self.report))
        self.assertEqual(result, dict(status='PASS', saved_observations=self.report['native_calls'],
            linux_oracle_observations=self.report['linux_oracle_calls'],
            refused_observations=self.report['refused_calls'], protected_observations=self.report['protected_calls'],
            compiled_incorrect_observations=4, new_subject_calls=0, new_subject_compiles=0, new_library_loads=0))

    def test_guest_scope(self):
        self.reject(lambda report: report['scope'].update(guest_executions=1), 'Changed component scope')

    def test_default_scope(self):
        self.reject(lambda report: report['scope'].update(default_runtime_integrated=True), 'Changed component scope')

    def test_access_order_claim(self):
        self.reject(lambda report: report['observed'].update(native_memory_access_order_measured=True), 'Changed observation claims')

    def test_observation_boolean_type(self):
        self.reject(lambda report: report['observed'].update(complete_roots=1), 'Changed observation claims')

    def test_input_identity(self):
        key = str(subject.author.SOURCE.relative_to(subject.ROOT))
        self.reject(lambda report: report['inputs'][key].update(sha256='0' * 64), 'Changed campaign inputs')

    def test_literal_count_type(self):
        self.reject(lambda report: report.update(literal_checks=float(report['literal_checks'])), 'Changed independent literal count')

    def test_native_count(self):
        self.reject(lambda report: report.update(native_calls=report['native_calls'] + 1), 'Changed native call count')

    def test_native_count_type(self):
        self.reject(lambda report: report.update(native_calls=float(report['native_calls'])), 'Changed native call count')

    def test_linux_count(self):
        self.reject(lambda report: report.update(linux_oracle_calls=report['linux_oracle_calls'] - 1), 'Changed Linux oracle count')

    def reject_oracle_library(self, replacement):
        receipt = copy.deepcopy(self.report['linux_reference'])
        with tempfile.TemporaryDirectory(prefix='HeptaKernel-casefold-oracle-', dir='/tmp') as directory:
            output = Path(directory)
            for name, identity in receipt['files'].items():
                destination = output / name
                destination.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(identity['path'], destination)
            library = output / 'linux-reference.so'
            shutil.copyfile(receipt['library']['path'], library)
            for stream_name in ('stdout', 'stderr'):
                stream_path = output / ('linux-reference.' + stream_name)
                shutil.copyfile(receipt[stream_name]['path'], stream_path)
                receipt[stream_name] = subject.native.identity(stream_path)
            receipt['output'] = str(output)
            receipt['files'] = {name: subject.native.identity(output / name) for name in receipt['files']}
            receipt['library'] = subject.native.identity(library)
            receipt['argv'] = subject.reference_argv(receipt['compiler']['path'], output)
            subject.verify_reference(receipt)
            library.write_bytes(replacement)
            receipt['library'] = subject.native.identity(library)
            with self.assertRaises(ValueError):
                subject.verify_reference(receipt)

    def test_oracle_non_elf_with_refreshed_identity(self):
        self.reject_oracle_library(b'Recorded C oracle replaced by a non-ELF text file.\n')

    def test_oracle_missing_exports_with_refreshed_identity(self):
        built = json.loads(Path(self.report['build_report']['path']).read_bytes())
        self.reject_oracle_library(Path(built['library']['path']).read_bytes())

    def test_oracle_missing_program_headers_with_refreshed_identity(self):
        raw = bytearray(Path(self.report['linux_reference']['library']['path']).read_bytes())
        struct.pack_into('<H', raw, 56, 0)
        self.reject_oracle_library(bytes(raw))

    def test_oracle_non_executable_load_with_refreshed_identity(self):
        raw = bytearray(Path(self.report['linux_reference']['library']['path']).read_bytes())
        program_offset = struct.unpack_from('<Q', raw, 32)[0]
        program_width, program_count = struct.unpack_from('<HH', raw, 54)
        changed = 0
        for program_index in range(program_count):
            offset = program_offset + program_width * program_index
            kind, flags = struct.unpack_from('<II', raw, offset)
            if kind == 1 and flags & 1:
                struct.pack_into('<I', raw, offset + 4, flags & ~1)
                changed += 1
        self.assertGreater(changed, 0)
        self.reject_oracle_library(bytes(raw))

    def test_oracle_zero_dynamic_symtab_with_refreshed_identity(self):
        raw = bytearray(Path(self.report['linux_reference']['library']['path']).read_bytes())
        program_offset = struct.unpack_from('<Q', raw, 32)[0]
        program_width, program_count = struct.unpack_from('<HH', raw, 54)
        changed = 0
        for program_index in range(program_count):
            program = struct.unpack_from('<II6Q', raw, program_offset + program_width * program_index)
            if program[0] == 2:
                for offset in range(program[2], program[2] + program[5], 16):
                    tag, value = struct.unpack_from('<qQ', raw, offset)
                    if tag == 6:
                        self.assertNotEqual(value, 0)
                        struct.pack_into('<Q', raw, offset + 8, 0)
                        changed += 1
        self.assertEqual(changed, 1)
        self.reject_oracle_library(bytes(raw))

    def changed_journal(self, edit, choose=lambda row: True):
        with tempfile.TemporaryDirectory(prefix='HeptaKernel-casefold-replay-', dir='/tmp') as directory:
            path = Path(directory) / 'changed.jsonl.gz'
            changed_index = None
            with gzip.open(self.report['journal']['path'], 'rt') as reader, gzip.open(path, 'wt') as writer:
                for line in reader:
                    row = json.loads(line)
                    if choose(row):
                        edit(row)
                        changed_index = row['index']
                        writer.write(subject.encoded(row) + '\n')
                        break
                    writer.write(line)
            self.assertIsNotNone(changed_index)
            self.reject(lambda report: report.update(journal=subject.native.identity(path)),
                        'Changed complete roots or result at ' + str(changed_index) + '$')

    def test_result_type_with_valid_identity(self):
        self.changed_journal(lambda row: row.update(result=float(row['result'])))

    def test_signed_result_with_valid_identity(self):
        self.changed_journal(lambda row: row.update(result=row['result'] & 0xffffffff),
            lambda row: row['result'] > (1 << 63))

    def test_nul_precedence_with_valid_identity(self):
        self.changed_journal(lambda row: row.update(result=(-97) & subject.catalog.MASK),
            lambda row: row['name'] == 'strncasecmp' and row['payloads_hex'] == ['0000a5', '41005a'])

    def changed_root(self, role, root, position):
        def edit(row):
            target = row['oracle'] if role == 'oracle' else row
            key = 'before_hex' if role == 'before' else 'after_hex'
            raw = bytearray.fromhex(target[key][root])
            raw[position] ^= 1
            target[key][root] = raw.hex()
        self.changed_journal(edit)

    def test_left_guard_with_valid_identity(self):
        self.changed_root('after', 0, 0)

    def test_right_guard_with_valid_identity(self):
        self.changed_root('after', 1, -1)

    def test_before_root_with_valid_identity(self):
        self.changed_root('before', 0, 0)

    def test_unused_suffix_with_valid_identity(self):
        self.changed_root('after', 0, 34)

    def test_oracle_root_with_valid_identity(self):
        self.changed_root('oracle', 1, 0)

    def test_missing_journal_row(self):
        with tempfile.TemporaryDirectory(prefix='HeptaKernel-casefold-replay-', dir='/tmp') as directory:
            path = Path(directory) / 'empty.jsonl.gz'
            with gzip.open(path, 'wt'):
                pass
            self.reject(lambda report: report.update(journal=subject.native.identity(path)), 'Missing ordinary observation')

    def test_extra_journal_row(self):
        with tempfile.TemporaryDirectory(prefix='HeptaKernel-casefold-replay-', dir='/tmp') as directory:
            path = Path(directory) / 'extra.jsonl.gz'
            shutil.copyfile(self.report['journal']['path'], path)
            with gzip.open(path, 'at') as writer:
                writer.write('{}\n')
            self.reject(lambda report: report.update(journal=subject.native.identity(path)), 'Trailing ordinary observations')

    def changed_protected(self, kind, field):
        receipt = json.loads(Path(self.report['protected_process']['path']).read_bytes())
        observed = json.loads(Path(receipt['stdout']['path']).read_bytes())
        with tempfile.TemporaryDirectory(prefix='HeptaKernel-casefold-protected-', dir='/tmp') as directory:
            directory = Path(directory)
            trace = directory / 'changed.jsonl.gz'
            changed = False
            with gzip.open(observed['trace']['path'], 'rt') as reader, gzip.open(trace, 'wt') as writer:
                for line in reader:
                    row = json.loads(line)
                    if row['kind'] == kind:
                        if field == 'result':
                            row['result'] ^= 1
                        else:
                            root = row['root'] if kind == 'alias' else row['roots'][0]
                            root['after_hex'] = '00' + root['after_hex'][2:]
                        writer.write(subject.encoded(row) + '\n')
                        changed = True
                        break
                    writer.write(line)
            self.assertTrue(changed)
            observed['trace'] = subject.native.identity(trace)
            stdout = directory / 'protected.stdout'
            stdout.write_text(subject.encoded(observed))
            receipt['stdout'] = subject.native.identity(stdout)
            receipt['argv'][-1] = str(trace)
            with self.assertRaisesRegex(ValueError, 'Changed protected observation'):
                subject.verify_protected(receipt, Path(self.report['build_report']['path']), self.report['python']['path'])

    def test_protected_result_with_valid_identities(self):
        self.changed_protected('guarded', 'result')

    def test_protected_root_with_valid_identities(self):
        self.changed_protected('guarded', 'root')

    def test_alias_root_with_valid_identities(self):
        self.changed_protected('alias', 'root')

    def test_null_result_with_valid_identities(self):
        self.changed_protected('null', 'result')

    def test_inaccessible_result_with_valid_identities(self):
        self.changed_protected('prot_none', 'result')

    def test_protected_process_failure(self):
        receipt = json.loads(Path(self.report['protected_process']['path']).read_bytes())
        receipt['exit_code'] = -11
        with self.assertRaisesRegex(ValueError, 'Protected subprocess failed'):
            subject.verify_protected(receipt, Path(self.report['build_report']['path']), self.report['python']['path'])

    def test_missing_compiled_control(self):
        with self.assertRaisesRegex(ValueError, 'Missing compiled controls'):
            subject.verify_controls(copy.deepcopy(self.report['controls'][:-1]))

    def test_compiled_control_result(self):
        rows = copy.deepcopy(self.report['controls'])
        rows[0]['result'] = 0
        with self.assertRaisesRegex(ValueError, 'Changed compiled control observation'):
            subject.verify_controls(rows)

    def test_compiled_control_boolean_count(self):
        rows = copy.deepcopy(self.report['controls'])
        rows[0]['native_calls'] = True
        with self.assertRaisesRegex(ValueError, 'Changed compiled control observation'):
            subject.verify_controls(rows)

    def test_compiled_control_root(self):
        rows = copy.deepcopy(self.report['controls'])
        rows[0]['after_hex'][0] = '00'
        with self.assertRaisesRegex(ValueError, 'Changed compiled control observation'):
            subject.verify_controls(rows)

    def test_changed_stack_bound_with_valid_identity(self):
        built = json.loads(Path(self.report['build_report']['path']).read_bytes())
        built['stack'][subject.entry('strcasecmp')]['body_bytes'] += 8
        with tempfile.TemporaryDirectory(prefix='HeptaKernel-casefold-stack-', dir='/tmp') as directory:
            path = Path(directory) / 'changed-build.json'
            path.write_text(subject.encoded(built))
            self.reject(lambda report: report.update(build_report=subject.native.identity(path)), 'Saved stack differs')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--report', required=True, type=Path)
    CasefoldReplay.report = json.loads(parser.parse_args().report.read_bytes())
    result = unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(CasefoldReplay))
    raise SystemExit(not result.wasSuccessful())


if __name__ == '__main__':
    main()
