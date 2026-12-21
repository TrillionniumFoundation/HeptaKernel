"""Local ELF fixture tests for the static campaign; no native validation credit."""
from __future__ import annotations

import copy
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import test_disk_init_callback_dispatch_image_binding as campaign
from test_disk_init_callback_dispatch_stack import CallbackFixture

runtime = campaign.runtime


def elf_fixture(bits, text, symbols):
    names = ('', '.text', '.data', '.symtab', '.strtab', '.shstrtab')
    section_strings = bytearray(b'\0')
    section_names = {'': 0}
    for name in names[1:]:
        section_names[name] = len(section_strings)
        section_strings.extend(name.encode() + b'\0')
    strings = bytearray(b'\0')
    stride = 24 if bits == 64 else 16
    records = bytearray(bytes(stride))
    data_names = {'captured_frame', 'exec_fetch_context', 'exec_fetch_context_end', 'runtime_state'}
    for name, address in sorted(symbols.items()):
        name_at = len(strings)
        strings.extend(name.encode() + b'\0')
        section = 2 if name in data_names else 1
        info = 18 if name.startswith('native_') else 16
        record = (struct.pack('<IBBHQQ', name_at, info, 0, section, address, 0) if bits == 64
                  else struct.pack('<IIIBBH', name_at, address, 0, info, 0, section))
        records.extend(record)
    contents = [
        ('.text', 1, 6, symbols['syscall_callback'], text, 0, 0, 16, 0),
        ('.data', 1, 3, symbols['captured_frame'], bytes(768), 0, 0, 8, 0),
        ('.symtab', 2, 0, 0, bytes(records), 4, 1, 8 if bits == 64 else 4, stride),
        ('.strtab', 3, 0, 0, bytes(strings), 0, 0, 1, 0),
        ('.shstrtab', 3, 0, 0, bytes(section_strings), 0, 0, 1, 0),
    ]
    header_bytes = 64 if bits == 64 else 52
    raw = bytearray(bytes(header_bytes))
    rows = [(0,) * 10]
    for name, kind, flags, address, content, link, info, alignment, stride in contents:
        raw.extend(bytes((-len(raw)) % alignment))
        offset = len(raw)
        raw.extend(content)
        rows.append((section_names[name], kind, flags, address, offset, len(content),
                     link, info, alignment, stride))
    raw.extend(bytes((-len(raw)) % (8 if bits == 64 else 4)))
    section_offset = len(raw)
    for row in rows:
        raw.extend(struct.pack('<IIQQQQIIQQ' if bits == 64 else '<10I', *row))
    ident = b'\x7fELF' + bytes((2 if bits == 64 else 1, 1, 1)) + bytes(9)
    if bits == 64:
        header = struct.pack('<16sHHIQQQIHHHHHH', ident, 2, 62, 1,
            symbols['syscall_callback'], 0, section_offset, 0, 64, 56, 0, 64, len(rows), 5)
    else:
        header = struct.pack('<16sHHIIIIIHHHHHH', ident, 2, 3, 1,
            symbols['syscall_callback'], 0, section_offset, 0, 52, 32, 0, 40, len(rows), 5)
    raw[:header_bytes] = header
    return bytes(raw)


class ImageBindingCampaignTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix='hepta-image-controls-unit-')
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        fixture = CallbackFixture(terminal_short=True)
        self.symbols = dict(fixture.symbols)
        self.symbols['exec_fetch_context_end'] = self.symbols['exec_fetch_context'] + 512
        self.originals = [elf_fixture(bits, fixture.raw, self.symbols) for bits in (64, 32)]
        self.paths = [self.root / name for name in ('original64.elf', 'original32.elf')]
        for path, raw in zip(self.paths, self.originals, strict=True):
            path.write_bytes(raw)
        self.parsed = [runtime.elf(raw) for raw in self.originals]
        self.binding = runtime.callback_dispatch_binding(*self.paths, self.symbols)
        self.cases = campaign.plan_controls(self.symbols, self.binding)
        self.line = campaign.rejection_line()
        self.output = self.root / 'controls'
        self.output.mkdir()

    def saved_fixture(self):
        runtime_output = self.root / 'saved-runtime'
        runtime_output.mkdir()
        source_root = self.root / 'source-fixture'
        source_root.mkdir()
        source = source_root / 'frozen.fixture'
        source.write_bytes(b'unchanged source receipt fixture')
        retained = runtime_output / 'inputs'
        retained.mkdir()
        (retained / source.name).write_bytes(source.read_bytes())
        native_paths, hashes = [], []
        for index in range(101):
            path = runtime_output / f'object-{index:03d}.fixture'
            path.write_bytes(f'unexecuted object receipt {index}'.encode())
            native_paths.append(str(path))
            hashes.append(runtime.sha(path.read_bytes()))
        executable = {key: runtime.identity(path) for key, path in zip(campaign.IMAGE_KEYS, self.paths, strict=True)}
        for key in ('observer', 'linker'):
            path = runtime_output / (key + '.fixture')
            path.write_bytes((key + ' receipt fixture').encode())
            executable[key] = runtime.identity(path)
        tool = runtime_output / 'tool.fixture'
        tool.write_bytes(b'unexecuted tool receipt fixture')
        built = dict(
            schema='heptakernel.disk-init-runtime-build.v1', status='BUILT',
            output=str(runtime_output), native_linked_object_count=101,
            native=dict(linked_object_count=101, object_paths=native_paths, object_sha256=hashes),
            source_inputs={source.name: runtime.identity(source)},
            tools=dict(fixture=runtime.identity(tool)), executable=executable,
            physical_binding=dict(symbols=self.symbols),
            native_callback_dispatch_binding=self.binding,
            runtime_qualified=False, guest_executions=0,
        )
        path = runtime_output / 'report.json'
        path.write_text(json.dumps(built, sort_keys=True) + '\n')
        return path, source_root, built

    def test_real_elf_parser_and_production_binding_accept_both_fixture_encodings(self):
        self.assertEqual([image['bits'] for image in self.parsed], [64, 32])
        self.assertTrue(all(image['kind'] == 2 for image in self.parsed))
        self.assertTrue(all(not image['segments'] for image in self.parsed))
        self.assertEqual(self.binding['bridge_status_bits'], 64)
        self.assertEqual(self.binding['terminal_action_bits'], 64)
        self.assertEqual(self.binding['status_bits'], 64)
        self.assertEqual(self.binding['root_bytes'], [160, 512])

    def test_all_22_controls_reach_the_production_transport_assertion(self):
        before = [runtime.identity(path) for path in self.paths]
        results = [campaign.reject_control(self.output, case, self.originals, self.parsed,
                                           self.symbols, self.line) for case in self.cases]
        self.assertEqual(len(results), 22)
        self.assertEqual(len({result['name'] for result in results}), 22)
        self.assertTrue(all(result['status'] == 'REJECT' for result in results))
        self.assertTrue(all(result['rejection_line'] == self.line for result in results))
        self.assertEqual(sum(case['images'] == ['image'] for case in self.cases), 4)
        self.assertEqual(before, [runtime.identity(path) for path in self.paths])
        self.assertEqual(self.originals, [path.read_bytes() for path in self.paths])
        self.assertTrue(all(result['native_executions'] == result['guest_executions'] ==
                            result['changed_image_executions'] == 0 for result in results))

    def test_each_mutation_changes_only_its_declared_equal_length_text_range(self):
        for case in self.cases:
            for raw, parsed in zip(self.originals, self.parsed, strict=True):
                with self.subTest(case=case['name'], bits=parsed['bits']):
                    changed, offset = campaign.mutate_text(raw, parsed, case)
                    before, after = bytes.fromhex(case['before_hex']), bytes.fromhex(case['after_hex'])
                    self.assertEqual(len(changed), len(raw))
                    self.assertEqual(changed[:offset], raw[:offset])
                    self.assertEqual(changed[offset + len(after):], raw[offset + len(before):])
                    self.assertEqual(changed[offset:offset + len(after)], after)
                    self.assertNotEqual(changed, raw)
                    self.assertEqual(runtime.elf(changed)['symbols'], parsed['symbols'])

    def test_second_image_only_copies_keep_elf64_byte_identical(self):
        for case in self.cases:
            if case['images'] != ['image']:
                continue
            with self.subTest(case=case['name']):
                paths, receipts, patches = campaign.copy_pair(self.output / case['name'],
                                                               self.originals, self.parsed, case)
                self.assertEqual(paths[0].read_bytes(), self.originals[0])
                self.assertNotEqual(paths[1].read_bytes(), self.originals[1])
                self.assertEqual([patch['image'] for patch in patches], ['image'])
                self.assertEqual(receipts['linked']['sha256'], runtime.sha(self.originals[0]))
                self.assertEqual(receipts['image'], runtime.identity(paths[1]))

    def test_mutator_refuses_wrong_original_noop_resize_and_out_of_text(self):
        original = self.cases[0]
        text = self.parsed[0]['sections']['.text']
        cases = [
            dict(original, before_hex='00' * 3),
            dict(original, after_hex=original['before_hex']),
            dict(original, after_hex='90'),
            dict(original, before_hex='', after_hex=''),
            dict(original, address=text['address'] - 1),
            dict(original, address=text['address'] + text['size']),
        ]
        for case in cases:
            with self.subTest(case=case):
                with self.assertRaises(campaign.CampaignError):
                    campaign.mutate_text(self.originals[0], self.parsed[0], case)
        parsed = copy.deepcopy(self.parsed[0])
        parsed['sections']['.text']['data'] += b'changed'
        with self.assertRaises(campaign.CampaignError):
            campaign.mutate_text(self.originals[0], parsed, original)

    def test_plan_rejects_unexpected_saved_adapter_shapes(self):
        for field in ('argument_bytes_hex', 'call_bytes_hex', 'action_bytes_hex',
                      'status_guard_bytes_hex', 'frame_restore_bytes_hex', 'epilogue_bytes_hex'):
            with self.subTest(field=field):
                binding = dict(self.binding)
                binding[field] = '90' + binding[field][2:]
                with self.assertRaises(campaign.CampaignError):
                    campaign.plan_controls(self.symbols, binding)

    def test_unrelated_errors_never_count_as_rejections(self):
        errors = [FileNotFoundError('missing image'), KeyError('missing symbol'),
                  ValueError('parser failure'), struct.error('short input'),
                  RuntimeError('unrelated failure'), AssertionError('unrelated assertion')]
        for index, error in enumerate(errors):
            case = dict(self.cases[0], name='unrelated-' + str(index))
            with self.subTest(error=type(error).__name__):
                with mock.patch.object(runtime, 'callback_dispatch_binding', side_effect=error):
                    with self.assertRaises(type(error)):
                        campaign.reject_control(self.output, case, self.originals, self.parsed,
                                                self.symbols, self.line)
                result = json.loads((self.output / case['name'] / 'result.json').read_bytes())
                self.assertEqual(result['status'], 'FAIL')
                self.assertNotIn('rejection_kind', result)

    def test_nontransport_assertion_inside_production_binding_is_not_a_pass(self):
        symbols = dict(self.symbols)
        symbols['exec_fetch_context_end'] += 8
        case = self.cases[0]
        with self.assertRaises(AssertionError):
            campaign.reject_control(self.output, case, self.originals, self.parsed, symbols, self.line)
        result = json.loads((self.output / case['name'] / 'result.json').read_bytes())
        self.assertEqual(result['status'], 'FAIL')
        self.assertNotIn('rejection_kind', result)

    def test_missing_second_copy_is_an_io_failure(self):
        original_copy = campaign.copy_pair

        def missing_copy(*args):
            result = original_copy(*args)
            result[0][1].unlink()
            return result

        case = next(case for case in self.cases if case['images'] == ['image'])
        with mock.patch.object(campaign, 'copy_pair', side_effect=missing_copy):
            with self.assertRaises(FileNotFoundError):
                campaign.reject_control(self.output, case, self.originals, self.parsed,
                                        self.symbols, self.line)
        result = json.loads((self.output / case['name'] / 'result.json').read_bytes())
        self.assertEqual(result['status'], 'FAIL')

    def test_unexpected_acceptance_fails_the_control(self):
        case = self.cases[0]
        with mock.patch.object(runtime, 'callback_dispatch_binding', return_value=self.binding):
            with self.assertRaisesRegex(campaign.CampaignError, 'accepted changed transport'):
                campaign.reject_control(self.output, case, self.originals, self.parsed,
                                        self.symbols, self.line)
        self.assertEqual(json.loads((self.output / case['name'] / 'result.json').read_bytes())['status'], 'FAIL')

    def test_campaign_report_counts_receipts_and_two_full_verifier_calls(self):
        path, source_root, built = self.saved_fixture()
        original_report = path.read_bytes()
        destination = self.root / 'campaign'
        with mock.patch.object(runtime, 'ROOT', source_root), \
                mock.patch.object(runtime, 'verify_runtime', return_value=built) as verify:
            result = campaign.run(path, destination)
        self.assertEqual(verify.call_args_list, [mock.call(path), mock.call(path)])
        self.assertEqual(result['status'], 'PASS')
        self.assertEqual((result['positive_controls'], result['planned_controls'],
                          result['attempted_controls'], result['rejected_controls']), (2, 22, 22, 22))
        self.assertEqual(result['second_image_only_controls'], 4)
        self.assertEqual(result['runtime_verifier'], 'build_disk_init_runtime.verify_runtime')
        self.assertTrue(result['original_runtime_reverified'])
        self.assertTrue(result['original_inputs_unchanged'])
        self.assertTrue(result['all_hash_receipts_reread'])
        self.assertFalse(result['runtime_qualified'])
        self.assertEqual(result['native_executions'], 0)
        self.assertEqual(result['guest_executions'], 0)
        self.assertEqual(json.loads((destination / 'report.json').read_bytes()), result)
        self.assertEqual(path.read_bytes(), original_report)
        self.assertEqual([p.read_bytes() for p in self.paths], self.originals)
        for relative, receipt in result['source_inputs'].items():
            self.assertEqual(runtime.identity(campaign.ROOT / relative), receipt)

    def test_saved_baseline_mismatch_stops_before_any_negative_control(self):
        path, source_root, built = self.saved_fixture()
        built = copy.deepcopy(built)
        built['native_callback_dispatch_binding']['terminal_action'] = 17
        destination = self.root / 'bad-baseline'
        with mock.patch.object(runtime, 'ROOT', source_root), \
                mock.patch.object(runtime, 'verify_runtime', return_value=built):
            with self.assertRaisesRegex(campaign.CampaignError, 'differs from saved baseline'):
                campaign.run(path, destination)
        result = json.loads((destination / 'report.json').read_bytes())
        self.assertEqual(result['status'], 'FAIL')
        self.assertEqual(result['attempted_controls'], 0)
        self.assertEqual(result['rejected_controls'], 0)
        self.assertFalse((destination / 'baseline').exists())

    def test_failed_authentication_and_missing_input_never_start_controls(self):
        path, source_root, built = self.saved_fixture()
        destination = self.root / 'refused-report'
        with mock.patch.object(runtime, 'verify_runtime', side_effect=AssertionError('unverified runtime')):
            with self.assertRaisesRegex(AssertionError, 'unverified runtime'):
                campaign.run(path, destination)
        result = json.loads((destination / 'report.json').read_bytes())
        self.assertFalse(result['original_runtime_verified'])
        self.assertEqual(result['rejected_controls'], 0)
        self.paths[1].unlink()
        destination = self.root / 'missing-input'
        with mock.patch.object(runtime, 'ROOT', source_root), \
                mock.patch.object(runtime, 'verify_runtime', return_value=built):
            with self.assertRaises(FileNotFoundError):
                campaign.run(path, destination)
        result = json.loads((destination / 'report.json').read_bytes())
        self.assertEqual(result['status'], 'FAIL')
        self.assertEqual(result['attempted_controls'], 0)

    def test_changed_source_during_controls_is_reported_as_failure(self):
        path, source_root, built = self.saved_fixture()
        protected_source = source_root / 'frozen.fixture'
        original_control = campaign.reject_control
        count = 0

        def change_source(*args):
            nonlocal count
            result = original_control(*args)
            count += 1
            if count == 22:
                protected_source.write_bytes(b'changed fixture source')
            return result

        destination = self.root / 'changed-input'
        with mock.patch.object(runtime, 'ROOT', source_root), \
                mock.patch.object(runtime, 'verify_runtime', return_value=built), \
                mock.patch.object(campaign, 'reject_control', side_effect=change_source):
            with self.assertRaisesRegex(campaign.CampaignError, 'original input changed'):
                campaign.run(path, destination)
        result = json.loads((destination / 'report.json').read_bytes())
        self.assertEqual(result['status'], 'FAIL')
        self.assertEqual(result['rejected_controls'], 22)
        self.assertFalse(result['original_runtime_reverified'])

    def test_existing_outputs_and_frozen_source_destinations_are_not_written(self):
        report, _, _ = self.saved_fixture()
        marker = self.output / 'existing.fixture'
        marker.write_bytes(b'keep original output')
        with self.assertRaises(FileExistsError):
            campaign.run(report, self.output)
        self.assertEqual(marker.read_bytes(), b'keep original output')
        self.assertFalse((self.output / 'report.json').exists())
        runtime_destination = report.parent / 'must-not-create'
        with self.assertRaisesRegex(campaign.CampaignError, 'outside the preserved runtime'):
            campaign.run(report, runtime_destination)
        self.assertFalse(runtime_destination.exists())
        forbidden = self.root / 'must-not-create'
        with mock.patch.object(campaign, 'ROOT', self.root):
            with self.assertRaisesRegex(campaign.CampaignError, 'outside the frozen source tree'):
                campaign.run(self.paths[0], forbidden)
        self.assertFalse(forbidden.exists())


if __name__ == '__main__':
    unittest.main()
