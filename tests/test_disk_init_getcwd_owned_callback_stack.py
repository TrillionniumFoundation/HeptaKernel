#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Offline derivation and return-byte refusals; no HIA, compiler or guest credit."""
from __future__ import annotations

import copy
import inspect
from pathlib import Path
import struct
import sys
from types import SimpleNamespace
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import author_disk_init_getcwd_owned_callback_stack as author
import check_disk_init_callback_dispatch_stack as legacy
import check_disk_init_syscall_exit_stack as original_prior
import check_disk_init_getcwd_owned_current_stack as current_prior
import check_disk_init_getcwd_owned_callback_stack as owned


class DerivationTests(unittest.TestCase):
    def test_complete_checker_inverse_and_all_original_functions_are_retained(self):
        checked = author.check()
        original = author.ORIGINAL.read_bytes()
        self.assertEqual(author.inverse(author.TARGET.read_bytes()), original)
        self.assertTrue(checked['complete_original_inverse'])
        self.assertEqual(set(checked['original_functions']),
                         {'source_paths', 'load_policy', 'bind_restore', 'prove', 'main'})
        for name in ('load_policy', 'bind_restore', 'main'):
            self.assertEqual(inspect.getsource(getattr(owned, name)),
                             inspect.getsource(getattr(legacy, name)))
        self.assertEqual(inspect.getsource(owned.prove).replace('    derivation.check()\n', '', 1),
                         inspect.getsource(legacy.prove))
        self.assertEqual((checked['stack_margin_multiple'], checked['additional_reserve_bytes']), (3, 4096))
        self.assertFalse(checked['runtime_qualified'])
        self.assertEqual(checked['guest_executions'], 0)

    def test_prior_is_explicit_and_no_legacy_module_globals_are_replaced(self):
        self.assertIs(owned.prior, current_prior)
        self.assertIs(legacy.prior, original_prior)
        self.assertEqual(owned.prior.BRIDGE_EXPORT, 'native_disk_init_getcwd_owned_frame')
        self.assertEqual(legacy.prior.BRIDGE_EXPORT, 'native_disk_init_usercopy_frame')
        self.assertEqual(owned.SCHEMA, 'heptakernel.disk-init-getcwd-owned-callback-stack-proof.v1')
        self.assertEqual(legacy.SCHEMA, 'heptakernel.disk-init-callback-dispatch-stack-proof.v1')

    def test_even_nonsemantic_original_checker_changes_are_refused(self):
        with self.assertRaisesRegex(ValueError, 'Complete original checker differs'):
            author.rendered(author.ORIGINAL.read_bytes() + b'\n')

    def test_checker_weakenings_and_old_prior_substitution_are_refused(self):
        raw = author.TARGET.read_bytes()
        mutations = [
            raw.replace(author.NEW_IMPORT, author.OLD_IMPORT, 1),
            raw.replace(author.NEW_SCHEMA, author.OLD_SCHEMA, 1),
            raw.replace(b'    derivation.check()\n', b'', 1),
            raw.replace(b'derivation.source_paths()|', b'', 1),
            raw.replace(b"maximum*policy['minimum_capacity_multiple']", b'maximum*2', 1),
            raw.replace(b"+policy['additional_reserve_bytes']", b'+0', 1),
            raw.replace(b"provider_call['caller_debt']+8+", b"provider_call['caller_debt']+0+", 1),
            raw.replace(b'original_saved_register_restore=True', b'original_saved_register_restore=False', 1),
        ]
        read = Path.read_bytes
        for index, changed in enumerate(mutations):
            self.assertNotEqual(changed, raw)
            with self.subTest(mutation=index):
                def bytes_for(path):
                    return changed if path == author.TARGET else read(path)
                with mock.patch.object(Path, 'read_bytes', bytes_for):
                    with self.assertRaisesRegex(ValueError, 'Complete derived callback checker differs'):
                        author.check()

    def test_original_policy_and_current_prior_bytes_are_pinned(self):
        read = Path.read_bytes
        for relative in author.PINS:
            changed_path = author.ROOT / relative
            with self.subTest(path=relative):
                def bytes_for(path):
                    content = read(path)
                    return content + b'\n' if path == changed_path else content
                with mock.patch.object(Path, 'read_bytes', bytes_for):
                    with self.assertRaisesRegex(ValueError, 'Fixed input differs'):
                        author.check()

    def test_guard_and_original_inputs_join_original_before_after_inventory(self):
        sources = owned.source_paths()
        self.assertLessEqual(legacy.source_paths(), sources)
        self.assertLessEqual(author.source_paths(), sources)
        self.assertTrue(all(path.is_file() for path in sources))

    def test_source_guard_refuses_before_any_image_or_predecessor_access(self):
        with mock.patch.object(author, 'check', side_effect=ValueError('source guard refuses')) as guard:
            with self.assertRaisesRegex(ValueError, 'source guard refuses'):
                owned.prove({}, {})
        guard.assert_called_once_with()

    def test_predecessor_refusal_propagates_with_explicit_native_dispatch_mode(self):
        class PredecessorRefused(Exception):
            pass
        predecessor = mock.Mock(side_effect=PredecessorRefused)
        policy = dict(required_exit_kind='hia-exit-publish-v1',
                      required_observation_kind='hia-callback-observe-v1')
        # Patch only this new module. No original checker globals are changed.
        with mock.patch.object(owned, 'prior', SimpleNamespace(prove=predecessor)), \
             mock.patch.object(owned, 'source_paths', return_value=set()), \
             mock.patch.object(owned, 'load_policy', return_value=(policy, {})):
            with self.assertRaises(PredecessorRefused):
                owned.prove({}, {})
        predecessor.assert_called_once_with({}, {}, expected_exit_kind='hia-exit-publish-v1',
            expected_callback_kind='hia-callback-observe-v1', callback_kind='native-dispatch')
        self.assertIs(owned.prior, current_prior)
        self.assertIs(legacy.prior, original_prior)

    def test_original_policy_keeps_threefold_margin_and_zero_execution_credit(self):
        policy, _ = owned.load_policy()
        self.assertEqual((policy['syscall_stack_bytes'], policy['minimum_capacity_multiple'],
                          policy['additional_reserve_bytes'], policy['expected_callback_debt']),
                         (262144, 3, 4096, 224))
        self.assertFalse(policy['ordinary_user_return_qualified'])
        self.assertFalse(policy['runtime_qualified'])
        self.assertEqual(policy['guest_executions'], 0)


def return_fixture():
    """An isolated 22-byte epilogue model, never a qualified native image."""
    base = 0x100000
    symbols = dict(callback_dispatch_guard_return=base, callback_finish_restore_frame_site=base,
        callback_finish_restore_return=base + 7, callback_finish_return_end=base + 22,
        process_exit=base + 22, fatal_status=base - 64, captured_frame=0x200000,
        syscall_top=0x340000)
    symbols[owned.EXPORT], symbols[owned.PROVIDER] = base - 48, base - 32
    raw = bytes.fromhex('48 8b 05') + struct.pack('<i', symbols['captured_frame'] - base - 7)
    raw += bytes.fromhex('48 83 c4 08 41 5f 41 5e 41 5d 41 5c 5d 5b c3')
    assert len(raw) == 22
    images = [dict(bits=bits, symbols={name: dict(value=value, section=1)
              for name, value in symbols.items()}, sections={'.text': dict(
              index=1, type=1, flags=6, address=base, size=len(raw), data=raw)}) for bits in (64, 32)]
    previous = dict(actual_dispatch_kind=current_prior.DISPATCH_KINDS[1],
        callback=dict(dispatch_transport=dict(end=base), refusal_branch=dict(target=symbols['fatal_status'])),
        initial_stack_bytes=224, callback_entry_debt=168, captured_frame_bytes=160)
    return symbols, images, previous


class ReturnTransportTests(unittest.TestCase):
    def test_complete_original_return_bytes_and_derived_stack_debt(self):
        symbols, images, previous = return_fixture()
        result = owned.bind_restore(images, symbols, previous)
        self.assertEqual(result, legacy.bind_restore(images, symbols, previous))
        self.assertEqual((result['bytes'], result['callback_entry_debt_after_epilogue'],
                          result['stack_debt_after_ret']), (22, 168, 160))
        self.assertEqual(result['epilogue_pop_order'], ['r15', 'r14', 'r13', 'r12', 'rbp', 'rbx'])
        self.assertEqual(result['returned_frame_register'], 'rax')

    def test_every_return_byte_in_each_image_is_required(self):
        symbols, images, previous = return_fixture()
        for image_index in (0, 1):
            for offset in range(22):
                with self.subTest(image=image_index, byte=offset):
                    changed = copy.deepcopy(images)
                    raw = bytearray(changed[image_index]['sections']['.text']['data'])
                    raw[offset] ^= 1
                    changed[image_index]['sections']['.text']['data'] = bytes(raw)
                    with self.assertRaisesRegex(owned.stack.ProofError, 'epilogue changed'):
                        owned.bind_restore(changed, symbols, previous)

    def test_old_boundaries_debt_and_both_image_requirements_remain(self):
        symbols, images, previous = return_fixture()
        for name in ('initial_stack_bytes', 'callback_entry_debt', 'captured_frame_bytes'):
            with self.subTest(debt=name):
                changed = dict(previous); changed[name] += 8
                with self.assertRaises(owned.stack.ProofError):
                    owned.bind_restore(images, symbols, changed)
        with self.assertRaisesRegex(owned.stack.ProofError, 'both ELF64 and ELF32'):
            owned.bind_restore(images[:1], symbols, previous)
        for name in ('callback_finish_restore_return', 'callback_finish_return_end'):
            with self.subTest(boundary=name):
                changed_symbols, changed_images = copy.deepcopy((symbols, images))
                changed_symbols[name] += 1
                for image in changed_images:
                    image['symbols'][name]['value'] += 1
                with self.assertRaises(owned.stack.ProofError):
                    owned.bind_restore(changed_images, changed_symbols, previous)


if __name__ == '__main__':
    unittest.main()
