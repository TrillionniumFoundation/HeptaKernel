"""Offline transport controls; synthetic image records are never executed."""
from __future__ import annotations

import copy
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import build_disk_init_runtime as runtime
from test_disk_init_callback_dispatch_stack import CallbackFixture


class CallbackDispatchRuntimeBindingTests(unittest.TestCase):
    def setUp(self):
        self.fixture = CallbackFixture(terminal_short=True)
        self.symbols = self.fixture.symbols
        self.symbols['exec_fetch_context_end'] = self.symbols['exec_fetch_context'] + 512
        self.images = copy.deepcopy(self.fixture.images)
        for image in self.images:
            image['symbols']['exec_fetch_context_end'] = dict(
                value=self.symbols['exec_fetch_context_end'], section=2, info=0, other=0)

    def bind(self):
        with tempfile.TemporaryDirectory(prefix='hepta-dispatch-transport-') as directory:
            paths = [Path(directory) / name for name in ('linked.snapshot', 'image.snapshot')]
            for path in paths:
                path.write_bytes(b'offline synthetic image')
            with mock.patch.object(runtime, 'elf', side_effect=self.images):
                return runtime.callback_dispatch_binding(*paths, self.symbols)

    def mutate(self, label, replacement, *, image_index=None, byte_offset=0):
        address = self.symbols[label] + byte_offset
        selected = self.images if image_index is None else [self.images[image_index]]
        for image in selected:
            section = image['sections']['.text']
            offset = address - section['address']
            content = bytearray(section['data'])
            content[offset:offset + len(replacement)] = replacement
            section['data'] = bytes(content)

    def test_complete_bridge_status_and_original_return_are_bound(self):
        result = self.bind()
        self.assertEqual(result['native_export'], 'native_disk_init_callback_dispatch')
        self.assertEqual(result['provider_export'], 'native_disk_init_callback_finish')
        self.assertEqual(result['root_bytes'], [160, 512])
        self.assertEqual(result['machine_argument_words'], 6)
        self.assertEqual((result['bridge_status_bits'], result['bridge_classification_bits']), (64, 32))
        self.assertEqual((result['terminal_action_bits'], result['status_bits']), (64, 64))
        self.assertTrue(result['captured_frame_reloaded_after_success'])
        self.assertTrue(result['original_saved_register_restore'])
        self.assertFalse(result['assembly_bridge_classification'])
        self.assertFalse(result['assembly_direct_finish_call'])

    def test_truncated_bridge_argument_is_rejected(self):
        self.mutate('callback_dispatch_arguments_site', bytes.fromhex('41 89 c1'))
        with self.assertRaises(AssertionError):
            self.bind()

    def test_wrong_frame_length_is_rejected(self):
        self.mutate('callback_dispatch_arguments_site', bytes.fromhex('a8'), byte_offset=11)
        with self.assertRaises(AssertionError):
            self.bind()

    def test_wrong_runtime_length_is_rejected(self):
        self.mutate('callback_dispatch_arguments_site', bytes.fromhex('01'), byte_offset=23)
        with self.assertRaises(AssertionError):
            self.bind()

    def test_wrong_frame_scalar_is_rejected(self):
        self.mutate('callback_dispatch_arguments_site', bytes.fromhex('49 89 f0'), byte_offset=27)
        with self.assertRaises(AssertionError):
            self.bind()

    def test_low_word_terminal_selection_is_rejected(self):
        self.mutate('callback_dispatch_action_site', bytes.fromhex('90 83 f8 10'))
        with self.assertRaises(AssertionError):
            self.bind()

    def test_low_word_refusal_is_rejected(self):
        self.mutate('callback_dispatch_action_return', bytes.fromhex('90 85 c0'))
        with self.assertRaises(AssertionError):
            self.bind()

    def test_changed_call_target_is_rejected(self):
        self.mutate('callback_dispatch_call_site', bytes.fromhex('00 00 00 00'), byte_offset=1)
        with self.assertRaises(AssertionError):
            self.bind()

    def test_second_image_is_checked(self):
        self.mutate('callback_dispatch_action_site', bytes.fromhex('48 83 f8 11'), image_index=1)
        with self.assertRaises(AssertionError):
            self.bind()

    def test_original_restore_is_required(self):
        self.mutate('callback_finish_restore_return', bytes.fromhex('48 83 c4 10'))
        with self.assertRaises(AssertionError):
            self.bind()

    def test_frame_reload_cannot_be_replaced_by_status(self):
        self.mutate('callback_finish_restore_frame_site', bytes.fromhex('31 c0 90'))
        with self.assertRaises(AssertionError):
            self.bind()

    def test_old_direct_finish_adapter_is_rejected(self):
        self.symbols['callback_finish_call_site'] = self.symbols['callback_dispatch_call_site']
        with self.assertRaises(AssertionError):
            self.bind()

    def test_second_image_old_adapter_symbol_is_rejected(self):
        self.images[1]['symbols']['callback_finish_call_site'] = dict(
            value=self.symbols['callback_dispatch_call_site'], section=1, info=0, other=0)
        with self.assertRaises(AssertionError):
            self.bind()

    def test_second_image_symbol_rebinding_is_rejected(self):
        self.images[1]['symbols']['callback_dispatch_call_site']['value'] += 1
        with self.assertRaises(AssertionError):
            self.bind()

    def test_image_encoding_order_is_checked(self):
        self.images[1]['bits'] = 64
        with self.assertRaises(AssertionError):
            self.bind()

    def test_adapter_symbol_must_belong_to_loaded_text(self):
        self.images[0]['symbols']['callback_dispatch_call_site']['section'] = 2
        with self.assertRaises(AssertionError):
            self.bind()


if __name__ == '__main__':
    unittest.main()
