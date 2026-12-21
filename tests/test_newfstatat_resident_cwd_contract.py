#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Offline resident-cwd contract checks; no compiler, native calls or guest boot."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
import struct
import sys
import unittest

if sys.flags.optimize or not __debug__:
    raise SystemExit('resident-cwd contract checks require Python assertions')

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]
import author_x86_vfs_newfstatat as author
import test_x86_vfs_newfstatat as oracle

BASE_SOURCE_SHA256 = '237f383083a5827574297fedbb5ef683056ebe9cd1a51ecd1d212590864677a5'
BASE_ENTRY_SHA256 = '2bbe2d7d64e8fc122e4c31189ddb1d0f362fc0a595a85a9d9cc7067f2d0b0f7b'


def evaluate_emitter(body, page, offset):
    """Evaluate only the straight-line emitter and abstract eight-byte writer."""
    before = bytes([0xd7]) * 32 + bytes(page) + bytes([0x4b]) * 32
    guarded = bytearray(before)
    values = {'offset': offset}
    writes = []
    for line in body.decode().splitlines():
        if line.startswith(('fn ', 'block ')) or line == 'end':
            continue
        constant = re.fullmatch(r'  (\w+):u64 = const\(\) (\{.*\})', line)
        add = re.fullmatch(r'  (\w+):u64 = int.add.wrap\((\w+),(\w+)\)', line)
        call = re.fullmatch(
            r'  (\w+):u32 = call\(user,(\w+),(\w+)\) \{"function":"nfat_write_word"\}',
            line)
        returned = re.fullmatch(r'  ret\((\w+)\)', line)
        if constant:
            values[constant[1]] = json.loads(constant[2])['value']
        elif add:
            values[add[1]] = (values[add[2]] + values[add[3]]) & oracle.MASK
        elif call:
            at, value = values[call[2]], values[call[3]]
            if not 0 <= at <= len(page) - 8:
                raise AssertionError(('emitter store outside user root', at))
            guarded[32 + at:40 + at] = value.to_bytes(8, 'little')
            values[call[1]] = 0
            writes.append((at, value))
        elif returned:
            return values[returned[1]], bytes(guarded), before, writes
        else:
            raise AssertionError(('unexpected emitter instruction', line))
    raise AssertionError('emitter did not return')


class ResidentCwdContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source, cls.contract = author.compose()
        cls.functions = author.functions(cls.source)
        cls.cwd_cases = list(oracle.resident_cwd_cases())

    def test_checked_in_source_and_contract_recompose(self):
        self.assertEqual(author.SOURCE.read_bytes(), self.source)
        self.assertEqual(author.ABI.read_bytes(), author.encoded(self.contract))
        self.assertEqual(self.contract['source_sha256'], hashlib.sha256(self.source).hexdigest())

    def test_public_abi_and_closed_graph_are_preserved(self):
        self.assertEqual(self.contract['root_bytes'], [224, 4096, 9024])
        self.assertEqual(self.contract['arguments'], ['q:readbuf', 'user:mutbuf', 'state:readbuf'])
        self.assertEqual(self.contract['result'], 'u64')
        self.assertEqual(self.contract['scalar_register_words'], 6)
        self.assertEqual(self.contract['effect_mask'], 14)
        self.assertEqual(self.contract['closed_graph'], dict(
            objects=1, abi_records=1, rel32_calls=0, native_gate_capacity=24,
            imports=0, ordinary_contract=1))
        self.assertEqual(len(self.functions), 27)
        self.assertEqual(self.source.count(b'buffer.store('), 2)
        self.assertEqual(self.functions['nfat_cwd_emit'].count(
            b'"function":"nfat_write_word"'), 18)
        self.assertNotIn(b'buffer.store(', self.functions['nfat_cwd_emit'])

    def test_root_ownership_and_cwd_binding_are_explicit(self):
        root = self.contract['resident_root']
        self.assertIn('resident filesystem namespace owner', root['owner'])
        self.assertIn('AT_FDCWD is permanently bound', root['cwd_binding'])
        self.assertEqual((root['stat_device'], root['stat_inode']), (1, 3))
        self.assertEqual(root['canonical_inode_ids'], [1, 2])
        self.assertEqual(root['namespace_child_inode_ids'], [1, 2])
        self.assertEqual((root['namespace_rows'], root['namespace_row_bytes'],
                          root['namespace_bytes']), (2, 48, 96))
        for key in ('immutable', 'clockless', 'caller_supplies_namespace_snapshot_of_this_root',
                    'stat_identity_outside_canonical_inode_slots',
                    'selected_before_canonical_inode_addressing',
                    'no_fd_or_ofd_representation', 'no_additional_state_bytes',
                    'regular_component_policy_unchanged', 'all_slash_absolute_root_supported'):
            self.assertIs(root[key], True, key)
        self.assertIs(root['nonempty_path_policy_unchanged'], False)
        self.assertIs(root['mounted_ext2_identity_or_metadata'], False)
        self.assertIs(root['cwd_changes_supported'], False)

    def test_root_metadata_has_independently_specified_values(self):
        metadata = self.contract['cwd_metadata']
        fields = ('device', 'inode', 'nlink', 'mode', 'uid', 'gid', 'rdev', 'size', 'blksize', 'blocks')
        self.assertEqual(tuple(metadata[key] for key in fields),
                         (1, 3, 2, 0o040755, 0, 0, 0, 96, 4096, 0))
        self.assertEqual(metadata['fields'], self.contract['metadata']['fields'])
        self.assertIs(metadata['timestamps_and_padding_and_reserved_zero'], True)
        self.assertIs(metadata['metadata_is_component_defined_not_observed_ext2'], True)
        self.assertIn('not inferred from caller credentials', metadata['ownership_policy'])
        self.assertIn('no allocated data blocks', metadata['block_policy'])

    def test_cwd_is_selected_before_canonical_inode_addressing(self):
        entry = self.functions['native_vfs_newfstatat']
        blocks = {match[1].decode(): match[0] for match in re.finditer(
            rb'^block (\w+)\([^\n]*\)\n(?:(?!^block |^end$).*\n)*', entry, re.M)}
        self.assertIn(b'pin(', blocks['empty_directory'])
        self.assertIn(b'"value":3', blocks['empty_directory'])
        self.assertIn(b'cwd_metadata(', blocks['metadata'])
        self.assertIn(b'regular_metadata(', blocks['metadata'])
        self.assertIn(b'"value":3', blocks['metadata'])
        self.assertIn(b'"function":"nfat_cwd_emit"', blocks['cwd_metadata'])
        self.assertNotIn(b'nfat_inode_base', blocks['metadata'] + blocks['cwd_metadata'])
        self.assertNotIn(b'nfat_field', blocks['cwd_metadata'])
        self.assertEqual(entry.count(b'"function":"nfat_inode_base"'), 1)
        self.assertIn(b'"function":"nfat_inode_base"', blocks['regular_metadata'])
        self.assertEqual(768 + (3 - 1) * 4112 + 8, 9000)

    def test_exact_inverse_recovers_frozen_component(self):
        self.assertEqual(self.source.count(author.ENTRY), 1)
        self.assertEqual(self.source.count(author.CWD_EMIT), 1)
        before_root = author.undo_root_path_delta(self.source)
        self.assertEqual(hashlib.sha256(before_root).hexdigest(), author.ROOT_PATH_BASE_SOURCE_SHA256)
        restored = before_root.replace(author.ENTRY, author.PRE_CWD_ENTRY, 1)
        restored = restored.replace(author.CWD_EMIT, b'', 1)
        self.assertEqual(hashlib.sha256(restored).hexdigest(), BASE_SOURCE_SHA256)
        self.assertEqual(hashlib.sha256(author.PRE_CWD_ENTRY).hexdigest(), BASE_ENTRY_SHA256)
        old_functions = author.functions(restored)
        self.assertEqual(len(old_functions), 26)
        self.assertEqual(set(self.functions) - set(old_functions), {'nfat_cwd_emit'})
        unchanged = set(old_functions) - {'native_vfs_newfstatat'}
        self.assertEqual(len(unchanged), 25)
        before_root_functions = author.functions(before_root)
        for name in unchanged:
            self.assertEqual(before_root_functions[name], old_functions[name], name)
        lineage = self.contract['source_lineage']
        self.assertEqual(lineage['retained_helper_count'], 22)
        self.assertEqual(set(lineage['modified_helpers']), {'pst_path_resolve'})
        self.assertEqual(lineage['resident_cwd_increment']['unchanged_function_count'], 25)
        self.assertIs(lineage['resident_cwd_increment']['complete_inverse_restores_base'], True)

    def test_independent_root_oracle_has_exact_layout(self):
        record = oracle.cwd_stat_bytes()
        self.assertEqual(len(record), 144)
        self.assertEqual(struct.unpack_from('<QQQIIIIQqqq', record),
                         (1, 3, 2, 0o040755, 0, 0, 0, 0, 96, 4096, 0))
        self.assertEqual(record[72:], bytes(72))
        for inode in (1, 2):
            self.assertNotEqual(record, oracle.stat_bytes(inode, 96))

    def test_emitter_matches_oracle_and_preserves_pure_canaries(self):
        for offset in (0, 1, 17, 3951, 3952):
            with self.subTest(offset=offset):
                result, after, before, writes = evaluate_emitter(
                    self.functions['nfat_cwd_emit'], oracle.DIRTY, offset)
                expected = before[:32 + offset] + oracle.cwd_stat_bytes() + before[32 + offset + 144:]
                self.assertEqual(result, 0)
                self.assertEqual(after, expected)
                self.assertEqual(after[:32], before[:32])
                self.assertEqual(after[-32:], before[-32:])
                self.assertEqual([at for at, value in writes],
                                 list(range(offset, offset + 144, 8)))

    def test_independent_oracle_detects_incorrect_root_attributes(self):
        body = self.functions['nfat_cwd_emit']
        for index, old, new in ((1, 3, 2), (2, 2, 1), (3, 0o040755, 0o100600),
                                (3, 0o040755, 0o040755 | (7 << 32)),
                                (4, 0, 7), (6, 96, 1), (8, 0, 8)):
            original = f'  value_{index}:u64 = const() {{"value":{old}}}\n'.encode()
            replacement = f'  value_{index}:u64 = const() {{"value":{new}}}\n'.encode()
            self.assertEqual(body.count(original), 1)
            changed = body.replace(original, replacement, 1)
            result, after, before, writes = evaluate_emitter(changed, oracle.DIRTY, 17)
            self.assertEqual(result, 0)
            self.assertNotEqual(after[49:193], oracle.cwd_stat_bytes())

    def test_all_cwd_fixtures_have_a_priori_outcomes(self):
        self.assertEqual(len(self.cwd_cases), 1056)
        self.assertEqual(len({(case.group, case.label) for case in self.cwd_cases}), 1056)
        for case in self.cwd_cases:
            with self.subTest(group=case.group, label=case.label):
                wanted = oracle.expected(*case.before)
                self.assertIsNotNone(case.known_status)
                self.assertEqual(wanted['signed_status'], case.known_status)
                self.assertEqual(wanted['after'][0], case.before[0])
                self.assertEqual(wanted['after'][2], case.before[2])
                if case.known_status:
                    self.assertEqual(wanted['after'], case.before)
                else:
                    self.assertEqual((wanted['inode'], wanted['size']), (3, 96))
                    offset = wanted['output_offset']
                    self.assertEqual(wanted['after'][1][offset:offset + 144], oracle.cwd_stat_bytes())

    def test_root_does_not_read_file_sizes_or_pin_epoch_as_size(self):
        selected = [case for case in self.cwd_cases if case.group == 'cwd-independent-file-state']
        self.assertEqual(len(selected), 600)
        epochs, sizes, occupied_counts = set(), set(), set()
        for case in selected:
            state = case.before[2]
            epochs.add(oracle.word(state, 9000))
            sizes.add((oracle.word(state, 776), oracle.word(state, 4888)))
            occupied_counts.add(sum(bool(oracle.word(state, fd * 32 + 8)) for fd in range(8)))
            wanted = oracle.expected(*case.before)
            self.assertEqual(wanted['signed_status'], 0)
            self.assertEqual((wanted['inode'], wanted['size']), (3, 96))
        self.assertEqual(epochs, {1, 2, 96, 1 << 63, oracle.MASK})
        self.assertEqual(sizes, {(0, 0), (1, 4096), (511, 512), (513, 4095), (4096, 0)})
        self.assertEqual(occupied_counts, {0, 1, 4, 8})

    def test_cwd_error_precedence(self):
        phases = {
            'graph-before-flags-namespace-output': 'canonical-graph',
            'flags-before-namespace-pin-output': 'flags',
            'flags-before-capture': 'flags',
            'capture-before-namespace': 'capture',
            'namespace-before-pin-output': 'namespace',
            'other-negative-before-pin-output': 'relative-descriptor',
            'pin-before-output': 'execution-pin',
            'writer-before-output': 'active-writer',
            'output-after-selection': 'output',
            'number-before-graph': 'number',
        }
        selected = [case for case in self.cwd_cases if case.group == 'cwd-error-precedence']
        self.assertEqual({case.label for case in selected}, set(phases))
        for case in selected:
            self.assertEqual(oracle.expected(*case.before)['phase'], phases[case.label], case.label)

    def test_path_output_overlaps_publish_after_capture(self):
        selected = [case for case in self.cwd_cases if case.group == 'cwd-path-output-overlap']
        self.assertEqual(len(selected), 12)
        for case in selected:
            wanted = oracle.expected(*case.before)
            result, after, before, writes = evaluate_emitter(
                self.functions['nfat_cwd_emit'], case.before[1], wanted['output_offset'])
            self.assertEqual(result, 0)
            self.assertEqual(after[32:-32], wanted['after'][1])
            self.assertEqual(after[:32] + after[-32:], before[:32] + before[-32:])

    def test_namespace_child_ids_remain_only_one_and_two(self):
        for offset in (0, 48):
            for pointer in (0, oracle.BASE + 256):
                case = oracle.fixture('contract', str((offset, pointer)), name=b'\0', pointer=pointer,
                    flags=oracle.EMPTY, namespace=oracle.with_word(oracle.catalog(), offset, 3))
                wanted = oracle.expected(*case.before)
                self.assertEqual((wanted['signed_status'], wanted['phase']), (-5, 'namespace'))
                self.assertEqual(wanted['after'], case.before)

    def test_nonempty_namespace_acceptances_and_refusals_stay_bounded(self):
        for name in (b'.', b'..', b'alpha/', b'alpha/beta', b'alpha//beta'):
            case = oracle.fixture('contract', name.hex(), name=name + b'\0', flags=oracle.EMPTY)
            self.assertEqual(oracle.expected(*case.before)['signed_status'], -95)
        for name, inode in ((b'alpha', 1), (b'/beta', 2), (b'///alpha', 1)):
            case = oracle.fixture('contract', name.hex(), name=name + b'\0', flags=oracle.EMPTY)
            wanted = oracle.expected(*case.before)
            self.assertEqual((wanted['signed_status'], wanted['phase'], wanted['inode']),
                             (0, 'publish-path', inode))
        for name in (b'/', b'//', b'/' * 63):
            case = oracle.fixture('contract', name.hex(), name=name + b'\0', flags=0, dirfd=-1)
            wanted = oracle.expected(*case.before)
            self.assertEqual((wanted['signed_status'], wanted['phase'], wanted['inode']),
                             (0, 'publish-root-path', 3))

    def test_empty_regular_fd_keeps_flag_and_namespace_bypass(self):
        case = oracle.fixture('contract', 'empty-fd', name=b'\0', pointer=0, dirfd=0,
            flags=oracle.MASK, namespace=bytes(96), state=oracle.state_of(oracle.layout()))
        wanted = oracle.expected(*case.before)
        self.assertEqual((wanted['signed_status'], wanted['phase'], wanted['inode'], wanted['size']),
                         (0, 'publish-empty-fd', 1, 6))
        offset = wanted['output_offset']
        self.assertEqual(wanted['after'][1][offset:offset + 144], oracle.stat_bytes(1, 6))

    def test_component_contract_does_not_claim_runtime_or_general_directories(self):
        self.assertIs(self.contract['runtime_qualified'], False)
        self.assertEqual(self.contract['full_linux_acceptance'], 'HOLD')
        scope = self.contract['scope']
        for key in ('directory_fds', 'mutable_cwd', 'mounted_ext2_metadata',
                    'general_directory_traversal', 'runtime_integrated',
                    'syscall_execution', 'kernel_entry'):
            self.assertIs(scope[key], False, key)
        self.assertIs(scope['at_empty_path_directory_metadata'], True)
        self.assertIs(scope['fixed_resident_cwd_only'], True)
        self.assertIs(scope['all_slash_absolute_root'], True)


if __name__ == '__main__':
    unittest.main()
