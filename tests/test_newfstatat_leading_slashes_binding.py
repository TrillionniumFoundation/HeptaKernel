"""Check exact newfstatat frame propagation without native execution."""
from __future__ import annotations
import copy
import json
from pathlib import Path
import re
import subprocess
import sys
import unittest
from unittest.mock import patch

if sys.flags.optimize or not __debug__:
    raise SystemExit('Frame binding tests require Python assertions')

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]
import author_vfs_frame_newfstatat as frame
import author_vfs_frame_getcwd as current_frame
import disk_init_memory_build_support as memory
import disk_init_usercopy_frame_build_support as usercopy
import vfs_newfstatat_support as component

PUBLISHED_FRAME_SHA256 = '3e0c611cdab56650e32be10057f87fa53d790e419a4952299675e36f8f6b5778'
LEADING_SLASH_FRAME_SHA256 = '6fd35cc325be8a932dc8383209f71a4d0f6046439ea9a4293671a828ba68159f'
RESIDENT_CWD_FRAME_SHA256 = '40238d462ed8fc0390be7b966e11ac01a59b15e7b3e13e09b451ac1fbdeb3c0c'
RETAINED_FRAME_SHA256 = '83e5e5b95b38e1d1293dc8a7ac5d1bfdd4e3613eb3d487fc3c41d36eb4776f41'
RETAINED_CONTRACT_SHA256 = '4f2c62602e51e56f632b2b39a2b8359925eae7089cdcbe9f21c6b8e394c7f085'
EXPECTED_PINS = {
    frame.PREVIOUS_AUTHOR: '9aec9b0350d2a8060e1d42bd5e0256fe16b184dccc004ff38815814e466a1dbf',
    frame.COMPONENT_SOURCE: 'a5f25131fc7ae9a755a32025e32e1797729cd999b4ff1680ec087f0fa14c76d4',
    frame.COMPONENT_ABI: '35f7a838819ca381f07c0dbc8801d577bf90d59018cc2f501f03d862ad3c1f73',
    frame.COMPONENT_AUTHOR: 'b7c2275ec083f8fa2df1d796193e330ca555d8d1df542766cd98c61db63dcd90',
    frame.COMPONENT_SUPPORT: '01c0becfa4220a299ad31bd604a6a528ac7adfdc04f6e88585105fcdbba411d8',
}
UPDATED_CONTRACT_FIELDS = (
    ('source_sha256',), ('shape', 'bytes'), ('shape', 'blocks'),
    ('shape', 'operation_and_terminator_lines'),
    ('source_lineage', 'complete_newfstatat_body_sha256'),
    ('newfstatat_owner', 'source_sha256'), ('newfstatat_owner', 'abi_sha256'),
    ('newfstatat_owner', 'author_sha256'), ('newfstatat_owner', 'support_sha256'),
    ('newfstatat_owner', 'complete_body_sha256'),
)


class LeadingSlashFrameBindingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.current_source = frame.SOURCE.read_bytes()
        cls.current_contract_bytes = frame.ABI.read_bytes()
        cls.current_contract = json.loads(cls.current_contract_bytes)
        cls.source, cls.contract_bytes = current_frame.inverse(cls.current_source, cls.current_contract_bytes)
        cls.contract = json.loads(cls.contract_bytes)
        cls.body = frame.component_body()
        cls.functions = frame.functions(cls.source)

    def replaced_bytes(self, replacements):
        original_read = Path.read_bytes

        def read_bytes(path):
            return replacements[path] if path in replacements else original_read(path)

        return patch.object(Path, 'read_bytes', read_bytes)

    def resident_cwd_frame(self):
        result = component.author.undo_root_path_delta(self.source)
        self.assertEqual(frame.sha(result), RESIDENT_CWD_FRAME_SHA256)
        self.assertEqual(component.author.apply_root_path_delta(result), self.source)
        return result

    def leading_slash_frame(self):
        resident = self.resident_cwd_frame()
        self.assertEqual(resident.count(component.author.ENTRY), 1)
        self.assertEqual(resident.count(component.author.CWD_EMIT), 1)
        self.assertEqual(self.functions['native_vfs_newfstatat'], component.author.ENTRY)
        self.assertEqual(self.functions['nfat_cwd_emit'], component.author.CWD_EMIT)
        result = resident.replace(component.author.ENTRY, component.author.PRE_CWD_ENTRY, 1)
        result = result.replace(component.author.CWD_EMIT, b'', 1)
        self.assertEqual(frame.sha(result), LEADING_SLASH_FRAME_SHA256)
        return result

    def published_frame(self):
        leading = self.leading_slash_frame()
        current = component.author.RESOLVE_LEADING_SLASHES
        previous = component.author.RESOLVE_SINGLE_SLASH
        resolver = frame.functions(leading)['nfat_path_resolve']
        self.assertEqual(leading.count(current), 1)
        self.assertEqual(resolver.count(current), 1)
        self.assertNotIn(previous, resolver)
        result = leading.replace(resolver, resolver.replace(current, previous, 1), 1)
        self.assertEqual(frame.sha(result), PUBLISHED_FRAME_SHA256)
        return result

    def predecessor(self):
        suffix = frame.SELECTOR + self.body
        self.assertTrue(self.source.endswith(suffix))
        result = self.source[:-len(suffix)]
        self.assertEqual(result.count(frame.NEW_PREDICATE), 1)
        self.assertEqual(result.count(frame.NEW_CALL), 1)
        return result.replace(frame.NEW_PREDICATE, frame.OLD_PREDICATE, 1).replace(
            frame.NEW_CALL, frame.OLD_CALL, 1)

    def test_component_pins_match_exact_current_dependencies(self):
        self.assertEqual(frame.PINNED, EXPECTED_PINS)
        for path, expected in EXPECTED_PINS.items():
            with self.subTest(path=str(path.relative_to(ROOT))):
                self.assertEqual(frame.sha(path.read_bytes()), expected)

    def test_complete_current_component_body_is_embedded(self):
        header = b'hia-asm.v1 hepta.hia.program.link-views.v1 selfhost_elf\nexports(native_vfs_newfstatat)\n'
        self.assertEqual(frame.COMPONENT_SOURCE.read_bytes(), header + self.body)
        self.assertTrue(self.source.endswith(frame.SELECTOR + self.body))
        component_functions = frame.functions(self.body)
        self.assertEqual(len(component_functions), 27)
        self.assertEqual(b''.join(component_functions.values()), self.body)
        for name, original in component_functions.items():
            with self.subTest(function=name):
                self.assertEqual(self.functions[name], original)

    def test_only_resolver_changes_from_published_frame(self):
        leading = self.leading_slash_frame()
        leading_functions = frame.functions(leading)
        original = self.published_frame()
        original_functions = frame.functions(original)
        self.assertEqual(list(leading_functions), list(original_functions))
        self.assertEqual(len(leading_functions), 72)
        changed = [name for name in leading_functions
                   if leading_functions[name] != original_functions[name]]
        self.assertEqual(changed, ['nfat_path_resolve'])
        self.assertEqual(len(leading_functions) - len(changed), 71)
        retained = leading.replace(leading_functions['nfat_path_resolve'], b'', 1)
        self.assertEqual(retained, original.replace(original_functions['nfat_path_resolve'], b'', 1))
        self.assertEqual(frame.sha(retained), RETAINED_FRAME_SHA256)
        self.assertEqual(self.functions['frame_path_metadata_select'], frame.SELECTOR)

    def test_only_cwd_entry_and_private_emitter_change_from_leading_frame(self):
        resident = self.resident_cwd_frame()
        resident_functions = frame.functions(resident)
        leading = self.leading_slash_frame()
        leading_functions = frame.functions(leading)
        self.assertEqual(len(resident_functions), 73)
        self.assertEqual(set(resident_functions) - set(leading_functions), {'nfat_cwd_emit'})
        self.assertEqual(set(leading_functions) - set(resident_functions), set())
        changed = [name for name in leading_functions
                   if leading_functions[name] != resident_functions[name]]
        self.assertEqual(changed, ['native_vfs_newfstatat'])
        retained = resident.replace(component.author.ENTRY, b'', 1)
        retained = retained.replace(component.author.CWD_EMIT, b'', 1)
        self.assertEqual(retained, leading.replace(component.author.PRE_CWD_ENTRY, b'', 1))

    def test_only_root_resolver_changes_from_resident_cwd_frame(self):
        resident = self.resident_cwd_frame()
        resident_functions = frame.functions(resident)
        self.assertEqual(list(self.functions), list(resident_functions))
        self.assertEqual(len(self.functions), 73)
        changed = [name for name in self.functions
                   if self.functions[name] != resident_functions[name]]
        self.assertEqual(changed, ['nfat_path_resolve'])
        self.assertEqual(self.source.replace(self.functions['nfat_path_resolve'], b'', 1),
                         resident.replace(resident_functions['nfat_path_resolve'], b'', 1))

    def test_composition_matches_exact_checked_in_predecessor(self):
        source, contract = frame.compose(self.source)
        self.assertEqual(source, self.source)
        self.assertEqual(frame.encoded(contract), self.contract_bytes)
        self.assertEqual(frame.compose(source), (source, contract))

    def test_complete_19_frame_predecessor_and_previous_author_are_retained(self):
        self.assertEqual(frame.BASE_COMMIT, '822aba0279f93e4921b37d7f49d32cf35802055b')
        self.assertEqual(frame.PREVIOUS_FRAME_COMMIT, '7c0de71ce6af54693d48ac289d8b13024b0d88d2')
        self.assertEqual(frame.BASE_SOURCE_SHA256,
                         '975611e1e6cc7b26f08a5dcdde6beac12f1c4c973c7a3c9edbf5bc08ab08f10d')
        self.assertEqual(frame.BASE_ABI_SHA256,
                         '85a0efee9503de226873ec95d9dc254432e0f6a0b90c8ea68a8e65453cbe53c5')
        predecessor = self.predecessor()
        self.assertEqual(frame.sha(predecessor), frame.BASE_SOURCE_SHA256)
        restored, contract = frame.previous.compose(predecessor)
        self.assertEqual(restored, predecessor)
        self.assertEqual(frame.sha(frame.encoded(contract)), frame.BASE_ABI_SHA256)
        self.assertEqual(len(frame.functions(predecessor)), 45)

    def test_frozen_predecessor_entrypoint_reconstructs_current_frame(self):
        source, contract = frame.compose(self.predecessor())
        self.assertEqual(source, self.source)
        self.assertEqual(frame.encoded(contract), self.contract_bytes)

    def test_all_other_contract_fields_are_unchanged(self):
        retained = copy.deepcopy(self.contract)
        self.assertEqual(retained['shape']['functions'], 73)
        self.assertEqual(retained['newfstatat_owner']['complete_functions'], 27)
        retained['shape']['functions'] = 72
        retained['newfstatat_owner']['complete_functions'] = 26
        for fields in UPDATED_CONTRACT_FIELDS:
            parent = retained
            for field in fields[:-1]:
                parent = parent[field]
            del parent[fields[-1]]
        self.assertEqual(frame.sha(frame.encoded(retained)), RETAINED_CONTRACT_SHA256)
        self.assertEqual(tuple(self.contract[field] for field in
            ('ordinary_graph_objects', 'ordinary_abi_records', 'ordinary_rel32_calls',
             'ordinary_prelink_capacity')), (32, 68, 42, 32))

    def test_complete_memory_source_binding_uses_current_component(self):
        bound = memory.frame_source_binding()
        self.assertEqual(bound['contract'], self.current_contract)
        self.assertEqual(bound['source']['sha256'], frame.sha(self.current_source))
        self.assertEqual(bound['abi']['sha256'], frame.sha(self.current_contract_bytes))
        self.assertEqual(bound['getcwd_exact_predecessor']['source_sha256'], frame.sha(self.source))
        self.assertEqual(bound['getcwd_exact_predecessor']['abi_sha256'], frame.sha(self.contract_bytes))
        self.assertEqual(bound['newfstatat_body_sha256'], frame.sha(self.body))
        self.assertTrue(bound['newfstatat_validation']['complete_recomposition_byte_identical'])
        self.assertEqual(bound['newfstatat_validation'], component.binding())
        self.assertEqual(bound['contract']['full_linux_acceptance'], 'HOLD')
        self.assertFalse(bound['newfstatat_validation']['contract']['runtime_qualified'])

    def test_complete_usercopy_source_binding_uses_current_component(self):
        bound = usercopy.source_binding()
        source, contract = usercopy.author.compose()
        self.assertEqual(usercopy.SOURCE.read_bytes(), source)
        self.assertEqual(frame.sha(source),
                         'd337fb70fba459929177a57875348ac942e35961797d6044142676f8bfeb285e')
        self.assertEqual(frame.sha(Path(usercopy.author.__file__).read_bytes()),
                         '90e0a6a70c9cab334b491cca9602dc38984cfd55f39f7688ceb52d65fbdd40b5')
        self.assertEqual(bound['contract'], contract)
        self.assertEqual(usercopy.ABI.read_bytes(), frame.encoded(contract))
        self.assertTrue(bound['complete_recomposition_byte_identical'])
        self.assertTrue(bound['inverse_adapter_byte_identical'])
        self.assertEqual(contract['providers']['native_vfs_newfstatat'], dict(
            source=str(frame.COMPONENT_SOURCE.relative_to(ROOT)),
            source_sha256=EXPECTED_PINS[frame.COMPONENT_SOURCE]))
        self.assertEqual(bound['ordinary_provider_sources']['native_vfs_newfstatat'],
                         component.identity(frame.COMPONENT_SOURCE))
        self.assertEqual(contract['full_linux_acceptance'], 'HOLD')
        self.assertFalse(contract['runtime_qualified'])
        self.assertFalse(contract['native_prelink_gate'])

    def test_usercopy_source_binding_rejects_previous_provider_pin(self):
        contract = json.loads(usercopy.ABI.read_bytes())
        provider = contract['providers']['native_vfs_newfstatat']
        self.assertEqual(provider['source_sha256'], EXPECTED_PINS[frame.COMPONENT_SOURCE])
        provider['source_sha256'] = '29888358f277e9fc003a1cb78fb355064d1efbd82358f6a67b5cbbd3bebcad6e'
        previous = frame.encoded(contract)
        self.assertEqual(frame.sha(previous),
                         'c9b6dddd4f755b4f2ff13e1e4fd819c79a3fe157e326a96f9b0c5032b0eac2a5')
        with self.replaced_bytes({usercopy.ABI: previous}):
            with self.assertRaises(AssertionError):
                usercopy.source_binding()

    def test_author_check_does_not_rewrite_inputs(self):
        paths = {frame.SOURCE, frame.ABI, Path(frame.__file__), Path(current_frame.__file__),
                 current_frame.COMPONENT_SOURCE, current_frame.COMPONENT_ABI, *EXPECTED_PINS}
        before = {path: path.read_bytes() for path in paths}
        result = subprocess.run([sys.executable, '-I', '-S', '-B', str(Path(current_frame.__file__)),
            '--check'], cwd=ROOT, stdin=subprocess.DEVNULL, capture_output=True, timeout=30,
            check=True)
        receipt = json.loads(result.stdout)
        self.assertEqual(receipt['status'], 'PASS')
        self.assertEqual(receipt['mode'], 'check')
        self.assertTrue(receipt['candidate_installed'])
        self.assertFalse(receipt['generated_files_written'])
        self.assertEqual((receipt['native_calls'], receipt['guest_boots']), (0, 0))
        self.assertEqual({path: path.read_bytes() for path in paths}, before)

    def test_optimized_python_is_rejected(self):
        for option in ('-O', '-OO'):
            with self.subTest(option=option):
                result = subprocess.run([sys.executable, '-I', '-S', '-B', option,
                    str(Path(frame.__file__)), '--check'], cwd=ROOT, stdin=subprocess.DEVNULL,
                    capture_output=True, timeout=30)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(b'Frame newfstatat authoring requires Python assertions', result.stderr)

    def test_each_pinned_origin_mutation_is_rejected(self):
        for path in EXPECTED_PINS:
            with self.subTest(path=str(path.relative_to(ROOT))):
                with self.replaced_bytes({path: path.read_bytes() + b'\n'}):
                    with self.assertRaisesRegex(AssertionError, re.escape(str(path))):
                        frame.component_body()

    def test_old_complete_frame_is_not_accepted_by_updated_pins(self):
        original = self.published_frame()
        with self.assertRaises(AssertionError):
            frame.compose(original)

    def test_preceding_leading_slash_frame_is_not_accepted_by_updated_pins(self):
        with self.assertRaises(AssertionError):
            frame.compose(self.leading_slash_frame())

    def test_memory_binding_rejects_old_frame_with_current_contract(self):
        with self.replaced_bytes({frame.SOURCE: self.published_frame()}):
            with self.assertRaises((AssertionError, ValueError)):
                memory.frame_source_binding()

    def test_incomplete_extended_or_reordered_component_suffix_is_rejected(self):
        functions = list(frame.functions(self.body).values())
        reordered = functions[1] + functions[0] + b''.join(functions[2:])
        candidates = {
            'truncated': self.source[:-1],
            'extra_bytes': self.source + b'\n',
            'duplicate_body': self.source + self.body,
            'reordered_body': self.source[:-len(self.body)] + reordered,
        }
        for name, source in candidates.items():
            with self.subTest(mutation=name):
                with self.assertRaises(AssertionError):
                    frame.compose(source)

    def test_selector_change_is_rejected(self):
        selected = frame.SELECTOR.replace(b'{"value":262}', b'{"value":263}', 1)
        self.assertNotEqual(selected, frame.SELECTOR)
        source = self.source.replace(frame.SELECTOR, selected, 1)
        with self.assertRaises(AssertionError):
            frame.compose(source)

    def test_retained_function_change_is_rejected(self):
        for name in ('frame_bridge_adapter', 'native_vfs_frame_bridge', 'native_vfs_fstat',
                     'native_vfs_path_stat'):
            with self.subTest(function=name):
                original = ('fn ' + name + '(').encode()
                replacement = ('fn ' + name + '_changed(').encode()
                self.assertEqual(self.source.count(original), 1)
                with self.assertRaises(AssertionError):
                    frame.compose(self.source.replace(original, replacement, 1))

    def test_memory_binding_rejects_contract_drift(self):
        mutations = (
            (('source_sha256',), '0' * 64),
            (('source_lineage', 'previous_author_sha256'), '0' * 64),
            (('source_lineage', 'complete_newfstatat_body_sha256'), '0' * 64),
            (('newfstatat_owner', 'complete_body_sha256'), '0' * 64),
            (('newfstatat_owner', 'support_sha256'), '0' * 64),
            (('metadata_dispatch', 'selector_body_sha256'), '0' * 64),
            (('ordinary_prelink_capacity',), 64),
            (('arguments',), ['raw:readbuf', 'user:mutbuf', 'context:mutbuf']),
            (('full_linux_acceptance',), 'PASS'),
        )
        for fields, value in mutations:
            with self.subTest(field='.'.join(fields)):
                contract = copy.deepcopy(self.current_contract)
                parent = contract
                for field in fields[:-1]:
                    parent = parent[field]
                parent[fields[-1]] = value
                with self.replaced_bytes({frame.ABI: frame.encoded(contract)}):
                    with self.assertRaises((AssertionError, ValueError)):
                        memory.frame_source_binding()

    def test_memory_binding_rejects_component_source_drift(self):
        changed = frame.COMPONENT_SOURCE.read_bytes() + b'\n'
        with self.replaced_bytes({frame.COMPONENT_SOURCE: changed}):
            with self.assertRaisesRegex(AssertionError, re.escape(str(frame.COMPONENT_SOURCE))):
                memory.frame_source_binding()


if __name__ == '__main__':
    unittest.main()
