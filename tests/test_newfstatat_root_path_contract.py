#!/usr/bin/env python3
"""Offline all-slash resident-root contracts; no native compiler, syscall or guest."""
from __future__ import annotations

from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]
import author_x86_vfs_newfstatat as author
import test_x86_vfs_newfstatat as oracle
from test_newfstatat_resident_cwd_contract import evaluate_emitter

BASE_SOURCE_SHA256 = '3da42e312f657d793c0279b5121a57463341e751254ffa139faf2732f604f03d'
BASE_RESOLVER_SHA256 = '52760274f408889126b7c405584a3948c221b02780095c8816c98be68bd9f29b'
BASE_ENTRY_SHA256 = '57d72b24c8a28d14156944992e9415644a35f2c1d60b7b16bc829ee481451f0d'
PRE_CWD_SOURCE_SHA256 = '237f383083a5827574297fedbb5ef683056ebe9cd1a51ecd1d212590864677a5'
PRE_LEADING_SLASH_SOURCE_SHA256 = '29888358f277e9fc003a1cb78fb355064d1efbd82358f6a67b5cbbd3bebcad6e'
NEW_FIXTURE_SHA256 = '2a16ca8c443f271ede5c6b9aa6475abf5c2e0f6a660b2c0cfb1d19022eee7508'


def evaluate_root_resolver(body, request_root, user_root, captured_length):
    """Evaluate the resolver prefix against bounded arrays, stopping at component handoff."""
    blocks = {}
    for match in re.finditer(r'^block (\w+)\(([^)]*)\)\n(.*?)(?=^block |^end$)',
                             body.decode(), re.M | re.S):
        parameters = [field.split(':')[0] for field in match[2].split(',') if field]
        blocks[match[1]] = (parameters, match[3].splitlines())
    values = {}
    label = 'start'
    incoming = (request_root, user_root, captured_length)
    reads = []
    pointer_offset = oracle.word(request_root, 32) - oracle.BASE

    def arguments(text):
        return [values[name] for name in text.split(',') if name]

    for step_number in range(256):
        if label in ('component', 'relative'):
            return dict(terminal=label, reads=reads, arguments=incoming)
        parameters, lines = blocks[label]
        if len(parameters) != len(incoming):
            raise AssertionError('Unexpected block argument count')
        values.update(zip(parameters, incoming))
        for line in lines:
            assignment = re.fullmatch(r'  (\w+):\w+ = ([\w.]+)\(([^)]*)\)(?: (\{.*\}))?', line)
            if assignment:
                name, operation, operands, attributes = assignment.groups()
                supplied = arguments(operands)
                attributes = json.loads(attributes) if attributes else {}
                if operation == 'const':
                    result = attributes['value']
                elif operation == 'call':
                    if attributes != {'function': 'nfat_path_request_at'} or supplied[1] != 32:
                        raise AssertionError('Unexpected resolver-prefix call')
                    result = oracle.word(supplied[0], 32)
                elif operation == 'int.sub.wrap':
                    result = (supplied[0] - supplied[1]) & oracle.MASK
                elif operation == 'int.add.wrap':
                    result = (supplied[0] + supplied[1]) & oracle.MASK
                elif operation == 'int.cast':
                    result = supplied[0]
                elif operation == 'compare.eq':
                    result = supplied[0] == supplied[1]
                elif operation == 'compare.ne':
                    result = supplied[0] != supplied[1]
                elif operation == 'buffer.load':
                    user, offset = supplied
                    if not pointer_offset <= offset < pointer_offset + captured_length:
                        raise AssertionError('Resolver read outside captured non-NUL bytes')
                    reads.append(offset)
                    result = user[offset]
                else:
                    raise AssertionError(('Unexpected resolver-prefix operation', operation))
                values[name] = result
                continue
            branch = re.fullmatch(r'  branch (\w+) (\w+)\(([^)]*)\) (\w+)\(([^)]*)\)', line)
            if branch:
                condition, yes, yes_arguments, no, no_arguments = branch.groups()
                label = yes if values[condition] else no
                incoming = tuple(arguments(yes_arguments if values[condition] else no_arguments))
                break
            jumped = re.fullmatch(r'  jump (\w+)\(([^)]*)\)', line)
            if jumped:
                label, operands = jumped.groups()
                incoming = tuple(arguments(operands))
                break
            returned = re.fullmatch(r'  ret\((\w+)\)', line)
            if returned:
                return dict(terminal='return', result=values[returned[1]], reads=reads)
            raise AssertionError(('Unexpected resolver-prefix line', line))
        else:
            raise AssertionError('Resolver block had no terminator')
    raise AssertionError('Resolver exceeded the finite block budget')


class RootPathContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source, cls.contract = author.compose()
        cls.functions = author.functions(cls.source)
        cls.before_root = author.undo_root_path_delta(cls.source)
        cls.old_functions = author.functions(cls.before_root)
        cls.root_cases = list(oracle.root_path_cases())
        cls.preflight = oracle.pure_preflight()

    def test_generated_source_contract_and_public_abi(self):
        self.assertEqual(author.SOURCE.read_bytes(), self.source)
        self.assertEqual(author.ABI.read_bytes(), author.encoded(self.contract))
        self.assertEqual(self.contract['source_sha256'], hashlib.sha256(self.source).hexdigest())
        self.assertEqual(self.contract['root_bytes'], [224, 4096, 9024])
        self.assertEqual(self.contract['arguments'], ['q:readbuf', 'user:mutbuf', 'state:readbuf'])
        self.assertEqual((self.contract['result'], self.contract['effect_mask'],
                          self.contract['scalar_register_words']), ('u64', 14, 6))
        self.assertEqual((self.contract['export'], self.contract['profile']),
                         ('native_vfs_newfstatat', 'hepta.hia.program.link-views.v1'))
        self.assertEqual(self.contract['closed_graph'], dict(objects=1, abi_records=1,
            rel32_calls=0, native_gate_capacity=24, imports=0, ordinary_contract=1))
        self.assertEqual(self.contract['shape'], dict(functions=27, blocks=144,
            operation_and_terminator_lines=794, source_bytes=56635))

    def test_exact_inverse_recovers_b835_and_changes_only_one_of_27_functions(self):
        self.assertEqual(hashlib.sha256(self.before_root).hexdigest(), BASE_SOURCE_SHA256)
        self.assertEqual(author.apply_root_path_delta(self.before_root), self.source)
        self.assertEqual(set(self.functions), set(self.old_functions))
        changed = {name for name, body in self.functions.items() if body != self.old_functions[name]}
        self.assertEqual(changed, {'nfat_path_resolve'})
        self.assertEqual(len(self.functions) - len(changed), 26)
        self.assertEqual(hashlib.sha256(self.old_functions['nfat_path_resolve']).hexdigest(),
                         BASE_RESOLVER_SHA256)
        lineage = self.contract['source_lineage']['root_path_increment']
        self.assertEqual(lineage['base_source_sha256'], BASE_SOURCE_SHA256)
        self.assertEqual((lineage['unchanged_function_count'], lineage['added_functions']), (26, 0))
        self.assertTrue(lineage['complete_inverse_restores_base'])

    def test_root_inverse_precedes_unchanged_cwd_and_leading_slash_inverses(self):
        self.assertEqual(self.source.count(author.RESOLVE_LEADING_SLASHES), 0)
        self.assertEqual(self.before_root.count(author.RESOLVE_LEADING_SLASHES), 1)
        before_cwd = self.before_root.replace(author.ENTRY, author.PRE_CWD_ENTRY, 1)
        before_cwd = before_cwd.replace(author.CWD_EMIT, b'', 1)
        self.assertEqual(hashlib.sha256(before_cwd).hexdigest(), PRE_CWD_SOURCE_SHA256)
        before_leading = before_cwd.replace(author.RESOLVE_LEADING_SLASHES,
                                            author.RESOLVE_SINGLE_SLASH, 1)
        self.assertEqual(hashlib.sha256(before_leading).hexdigest(), PRE_LEADING_SLASH_SOURCE_SHA256)
        self.assertEqual(self.contract['source_lineage']['root_path_increment']['inverse_order'],
                         ['root-path', 'resident-cwd', 'leading-slashes'])
        self.assertEqual(author.CWD_BASE_SOURCE_SHA256, PRE_CWD_SOURCE_SHA256)

    def test_delta_requires_exactly_one_expected_site(self):
        for raw in (b'', self.before_root, self.source + author.ROOT_PATH_AFTER):
            with self.subTest(operation='inverse', bytes=len(raw)), self.assertRaises(AssertionError):
                author.undo_root_path_delta(raw)
        for raw in (b'', self.source, self.before_root + author.ROOT_PATH_BEFORE):
            with self.subTest(operation='forward', bytes=len(raw)), self.assertRaises(AssertionError):
                author.apply_root_path_delta(raw)

    def test_source_walk_accepts_every_bounded_slash_length_without_reading_nul(self):
        body = self.functions['nfat_path_resolve']
        for slash_count in range(1, 64):
            for offset in (0, 17, oracle.PAGE - slash_count - 1):
                case = oracle.fixture('source-walk', f'{slash_count}-{offset}',
                    name=b'/' * slash_count + b'\0', offset=offset, dirfd=8)
                observed = evaluate_root_resolver(body, case.before[0], case.before[1], slash_count)
                self.assertEqual((observed['terminal'], observed['result']), ('return', 3))
                self.assertEqual(observed['reads'], list(range(offset, offset + slash_count)))
                self.assertLessEqual(len(observed['reads']) - 1, 62)

    def test_source_walk_preserves_nonroot_component_handoff(self):
        for pathname in (b'/alpha', b'///alpha/', b'//.', b'/' * 62 + b'x'):
            case = oracle.fixture('source-walk', pathname.hex(), name=pathname + b'\0')
            observed = evaluate_root_resolver(self.functions['nfat_path_resolve'],
                case.before[0], case.before[1], len(pathname))
            leading = len(pathname) - len(pathname.lstrip(b'/'))
            self.assertEqual(observed['terminal'], 'component')
            self.assertEqual(observed['reads'], list(range(256, 256 + leading + 1)))

    def test_root_metadata_dispatch_precedes_inode_base_and_pin_addressing(self):
        entry = self.functions['native_vfs_newfstatat']
        self.assertEqual(hashlib.sha256(entry).hexdigest(), BASE_ENTRY_SHA256)
        blocks = {match[1].decode(): match[0] for match in re.finditer(
            rb'^block (\w+)\([^\n]*\)\n(?:(?!^block |^end$).*\n)*', entry, re.M)}
        self.assertIn(b'"value":3', blocks['metadata'])
        self.assertIn(b'cwd_metadata(', blocks['metadata'])
        self.assertIn(b'"function":"nfat_cwd_emit"', blocks['cwd_metadata'])
        self.assertNotIn(b'nfat_inode_base', blocks['metadata'] + blocks['cwd_metadata'])
        self.assertNotIn(b'nfat_field', blocks['metadata'] + blocks['cwd_metadata'])
        self.assertEqual(entry.count(b'"function":"nfat_inode_base"'), 1)
        self.assertEqual((768 + (3 - 1) * 4112, 768 + (3 - 1) * 4112 + 8), (8992, 9000))
        self.assertEqual(self.functions['nfat_cwd_emit'], self.old_functions['nfat_cwd_emit'])

    def test_exact_144_byte_record_uses_the_unchanged_emitter(self):
        record = oracle.cwd_stat_bytes()
        self.assertEqual(len(record), 144)
        self.assertEqual(struct.unpack_from('<QQQIIIIQqqq', record),
                         (1, 3, 2, 0o040755, 0, 0, 0, 0, 96, 4096, 0))
        self.assertEqual(record[72:], bytes(72))
        for offset in (0, 1, 17, 3951, 3952):
            result, after, before, writes = evaluate_emitter(author.CWD_EMIT, oracle.DIRTY, offset)
            self.assertEqual(result, 0)
            self.assertEqual(after, before[:32 + offset] + record + before[32 + offset + 144:])
            self.assertEqual(len(writes), 18)

    def test_all_added_fixtures_have_independent_authored_statuses_and_preservation(self):
        self.assertEqual(len(self.root_cases), 2795)
        self.assertEqual(len({(case.group, case.label) for case in self.root_cases}), 2795)
        self.assertEqual(dict(Counter(case.group for case in self.root_cases)),
                         oracle.ROOT_PATH_ADDED_GROUP_COUNTS)
        for case in self.root_cases:
            wanted = oracle.expected(*case.before)
            self.assertEqual(wanted['signed_status'], case.known_status, (case.group, case.label))
            self.assertEqual(wanted['after'][0], case.before[0])
            self.assertEqual(wanted['after'][2], case.before[2])
            if case.known_status:
                self.assertEqual(wanted['after'], case.before)
            else:
                self.assertEqual((wanted['inode'], wanted['size'], wanted['phase']),
                                 (3, 96, 'publish-root-path'))
                offset = wanted['output_offset']
                self.assertEqual(wanted['after'][1], case.before[1][:offset] + oracle.cwd_stat_bytes()
                                 + case.before[1][offset + 144:])

    def test_all_slash_paths_ignore_dirfd_and_do_not_require_empty_flag(self):
        selected = [case for case in self.root_cases if case.group == 'root-length-dirfd']
        self.assertEqual(len(selected), 63 * 14 * 2)
        observed = {(len(oracle.capture(case.before[1], oracle.word(case.before[0], 32),
                    oracle.word(case.before[0], 64))[1]), oracle.word(case.before[0], 24),
                    oracle.word(case.before[0], 64)) for case in selected}
        expected = {(length, descriptor & oracle.MASK, flags) for length in range(1, 64)
                    for descriptor in oracle.ROOT_PATH_DIRFDS for flags in (0, oracle.EMPTY)}
        self.assertEqual(observed, expected)
        flags = {oracle.word(case.before[0], 64) & 0xffffffff for case in self.root_cases
                 if case.group == 'root-all-flags'}
        self.assertEqual(flags, set(oracle.accepted_flags()))
        for case in self.root_cases:
            if case.group == 'root-unknown-flags':
                self.assertEqual(oracle.expected(*case.before)['phase'], 'flags')

    def test_capture_limits_page_ends_and_nul_termination_remain_distinct(self):
        selected = [case for case in self.root_cases if case.group == 'root-capture-boundaries']
        self.assertEqual(Counter(case.known_status for case in selected), {0: 6, -14: 6, -36: 3})
        for case in selected:
            wanted = oracle.expected(*case.before)
            if case.known_status:
                self.assertEqual(wanted['phase'], 'capture')
            else:
                self.assertEqual(wanted['phase'], 'publish-root-path')
        self.assertEqual(self.contract['pathname']['absolute_root_path']['slash_count_range'], [1, 63])
        self.assertFalse(self.contract['pathname']['leading_slash_scan']['reads_nul'])

    def test_error_precedence_remains_explicit(self):
        phases = {
            'number-before-graph': 'number', 'graph-before-flags-and-capture': 'canonical-graph',
            'flags-before-capture-limit': 'flags', 'flags-before-capture-fault': 'flags',
            'capture-limit-before-namespace': 'capture', 'capture-fault-before-namespace': 'capture',
            'namespace-before-pin': 'namespace', 'pin-before-output': 'execution-pin',
            'writer-before-output': 'active-writer', 'output-after-root': 'output',
            'ignored-closed-fd-before-pin': 'execution-pin',
            'ignored-regular-fd-before-output': 'output', 'root-no-empty-bypass-flags': 'flags',
            'root-no-empty-bypass-namespace': 'namespace',
        }
        selected = [case for case in self.root_cases if case.group == 'root-error-precedence']
        self.assertEqual({case.label for case in selected}, set(phases))
        for case in selected:
            self.assertEqual(oracle.expected(*case.before)['phase'], phases[case.label], case.label)

    def test_namespace_is_checked_and_root_is_not_a_canonical_child_slot(self):
        for case in self.root_cases:
            if case.group == 'root-namespace-refusal':
                self.assertEqual(oracle.expected(*case.before)['phase'], 'namespace')
        self.assertEqual(self.contract['resident_root']['canonical_inode_ids'], [1, 2])
        self.assertEqual(self.contract['resident_root']['namespace_child_inode_ids'], [1, 2])
        for offset in (0, 48):
            case = oracle.fixture('root-child-slot', str(offset), name=b'/\0',
                namespace=oracle.with_word(oracle.catalog(), offset, 3), dirfd=-1)
            wanted = oracle.expected(*case.before)
            self.assertEqual((wanted['signed_status'], wanted['phase']), (-5, 'namespace'))

    def test_root_record_is_independent_of_sizes_occupancy_and_pin_epoch(self):
        selected = [case for case in self.root_cases if case.group == 'root-independent-file-state']
        self.assertEqual(len(selected), 300)
        self.assertEqual({oracle.word(case.before[2], 9000) for case in selected},
                         {1, 2, 96, 1 << 63, oracle.MASK})
        for case in selected:
            wanted = oracle.expected(*case.before)
            self.assertEqual((wanted['inode'], wanted['size']), (3, 96))
        for case in self.root_cases:
            if case.group == 'root-execution-pin':
                self.assertEqual(oracle.expected(*case.before)['phase'], 'execution-pin')

    def test_overlaps_publish_only_after_the_complete_name_is_consumed(self):
        selected = [case for case in self.root_cases if case.group == 'root-output-overlap']
        self.assertEqual(len(selected), 60)
        for case in selected:
            wanted = oracle.expected(*case.before)
            result, after, before, writes = evaluate_emitter(author.CWD_EMIT,
                case.before[1], wanted['output_offset'])
            self.assertEqual(result, 0)
            self.assertEqual(after[32:-32], wanted['after'][1])
            self.assertEqual(after[:32] + after[-32:], before[:32] + before[-32:])
            self.assertEqual(len(writes), 18)

    def test_other_path_forms_and_unsupported_features_remain_outside_scope(self):
        selected = [case for case in self.root_cases if case.group == 'root-other-syntax-refusal']
        self.assertEqual(Counter(case.known_status for case in selected), {-95: 28, -9: 4, -20: 4})
        for case in selected:
            self.assertFalse(oracle.expected(*case.before)['publication'])
        scope = self.contract['scope']
        for field in ('symbolic_links', 'general_directory_traversal', 'directory_fds',
                      'mutable_cwd', 'mounted_ext2_metadata', 'runtime_integrated',
                      'syscall_execution', 'kernel_entry'):
            self.assertFalse(scope[field], field)
        self.assertTrue(scope['all_slash_absolute_root'])
        self.assertFalse(self.contract['runtime_qualified'])
        self.assertEqual(self.contract['full_linux_acceptance'], 'HOLD')

    def test_old_input_identity_counts_and_only_26_model_result_changes(self):
        delta = self.preflight['root_path_increment']
        self.assertEqual(delta['previous_model_cases'], 11920)
        self.assertEqual(delta['previous_signed_status_counts'], oracle.ROOT_PATH_BASE_STATUSES)
        self.assertEqual(delta['historical_fixture_and_expected_status_sha256'],
                         oracle.ROOT_PATH_BASE_FIXTURE_SHA256)
        self.assertEqual(delta['existing_status_transitions'], {'-95->0': 25, '-95->-5': 1})
        self.assertEqual((delta['changed_existing_cases'], delta['unchanged_existing_cases']), (26, 11894))
        self.assertEqual(delta['updated_existing_signed_status_counts']['0'], 6801)
        self.assertTrue(delta['complete_other_existing_model_results_unchanged'])

    def test_expanded_counts_are_model_predictions_with_zero_execution_credit(self):
        self.assertEqual(self.preflight['model_cases'], 14715)
        self.assertEqual(self.preflight['a_priori_status_assertions'], 14715)
        self.assertEqual(self.preflight['fixture_and_expected_status_sha256'], NEW_FIXTURE_SHA256)
        self.assertEqual(self.preflight['signed_status_counts'], {
            '0': 9353, '-14': 139, '-2': 74, '-22': 305, '-5': 174,
            '-9': 4497, '-38': 12, '-36': 42, '-95': 82, '-20': 37})
        self.assertEqual((self.preflight['phases']['publish-cwd'],
                          self.preflight['phases']['publish-root-path']), (908, 2577))
        self.assertEqual(self.preflight['root_path_increment']['added_model_cases'], 2795)
        self.assertEqual(self.preflight['root_path_increment']['added_signed_status_counts'],
                         oracle.ROOT_PATH_ADDED_STATUSES)
        for field in ('native_calls', 'guest_boots', 'actual_syscalls'):
            self.assertEqual(self.preflight[field], 0)


if __name__ == '__main__':
    unittest.main()
