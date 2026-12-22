#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Derive an explicit current103 PIO consumer without altering the original oracle."""
from __future__ import annotations
import argparse
import ast
import hashlib
import json
from pathlib import Path
import re
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Current103 PIO derivation requires assertions')
ROOT = Path(__file__).resolve().parents[1]
BASE = 'tests/disk_init_getcwd_owned_current_pio_runtime_support.py'
BASE_TEST = 'tests/test_disk_init_getcwd_owned_current_pio_runtime_support.py'
SUPPORT = 'tests/disk_init_path_stat_root_current_pio_runtime_support.py'
TEST = 'tests/test_disk_init_path_stat_root_current_pio_runtime_support.py'
ENTRY = 'tests/test_disk_init_path_stat_root_current_pio_runtime.py'
CONTRACT = 'compatibility/current103-pio-source-contract.json'
PINS = {
    BASE: 'f3b3122db93f17b5eefbc40f0c3ad1181f19f0bfd5bac912489f0bad7cb00a9f',
    BASE_TEST: 'b88eba0ced2101e5c7e597b6be67f2f7917945c974b51b09c33c5f380314d551',
    'tests/disk_init_path_stat_root_current_runtime_support.py':
        'f6dd24bc48a5c7aaa5c1b4bef6fd2f94349e873db942fa0f3c7d30ff87106a23',
}
SCHEMA = 'heptakernel.current103-pio-source-derivation.v1'
UNCHANGED = (
    'case_matrix', 'pio_contract', 'provider_contract', 'bound_text',
    'launch_binding', 'journal_binding', 'program_binding',
    'check_observations', 'totals',
)


def require(value, message):
    if not value:
        raise ValueError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n').encode()


def invert(text, edits):
    for row in reversed(edits):
        start = row['start']
        require(text[start:start + len(row['after'])] == row['after'], 'PIO inverse span differs')
        text = text[:start] + row['before'] + text[start + len(row['after']):]
    return text


def transform(original, kind):
    text = original
    edits = []

    def change(before, after, expected=None, reason='Explicit current103 binding'):
        nonlocal text
        require(before and before != after, 'Invalid PIO source edit')
        starts = [m.start() for m in re.finditer(re.escape(before), text)]
        require(starts and (expected is None or len(starts) == expected),
                'PIO edit occurrence count differs: ' + repr(before))
        for start in reversed(starts):
            require(text[start:start + len(before)] == before, 'PIO edit span differs')
            edits.append(dict(start=start, before=before, after=after, reason=reason))
            text = text[:start] + after + text[start + len(before):]

    change('Current102', 'Current103')
    change('current102', 'current103')
    change('disk_init_getcwd_owned_current_pio', 'disk_init_path_stat_root_current_pio')
    if kind == 'support':
        change('heptakernel.disk-init-getcwd-owned-current-pio-qualification.v1',
               'heptakernel.disk-init-path-stat-root-current-pio-qualification.v1', 1)
        change('import disk_init_getcwd_owned_current_runtime_support as common\n',
               'import disk_init_getcwd_owned_current_runtime_support as common\n'
               'import disk_init_path_stat_root_current_runtime_support as root_runtime\n'
               'import author_disk_init_path_stat_root_current_pio as authored\n', 1)
        change('import disk_init_getcwd_owned_frame_build_support as active_caller',
               'import disk_init_path_stat_root_successor_build_support as active_caller', 1)
        change('def oracle_binding():\n    ordinary = common.oracle_binding()',
               'def oracle_binding():\n'
               '    derivation = authored.check()\n'
               '    root_binding = root_runtime.oracle_binding()\n'
               '    ordinary = common.oracle_binding()', 1,
               'Keep original PIO aliases and require independent current103 source and oracle bindings')
        change("return dict(ordinary=ordinary, sources=sources, original_globals_mutated=False,",
               "return dict(ordinary=ordinary, sources=sources, original_globals_mutated=False,\n"
               "        source_derivation=derivation, current103_oracle_binding=root_binding,", 1)
        for before, after in (
            ("== 102, 'Current native inventory differs'", "== 103, 'Current native inventory differs'"),
            ("== 102 for row in saved_images", "== 103 for row in saved_images"),
            ("active_native_objects=102", "active_native_objects=103"),
            ("native_object_count=102", "native_object_count=103"),
            ("report.get('native_object_count'), 102", "report.get('native_object_count'), 103"),
            ("('active', 101, active_caller)", "('active', 102, active_caller)"),
            ("('active', 101)", "('active', 102)"),
            ("not {75, 101} & set(provider_indices.values())",
             "not {75, 101, 102} & set(provider_indices.values())"),
            ("image['executable_binding']['candidate_text']['contract']",
             "image['executable_binding']['added_text'][1]['contract']"),
        ):
            change(before, after, 1)
        change('        contract = userviews_contract.inspect_object(raw, imports=owner.IMPORTS, exports=owner.EXPORTS)',
               "        if label == 'retained':\n"
               "            signatures = dict(imports=owner.IMPORTS, exports=owner.EXPORTS)\n"
               "        else:\n"
               "            declared = active_caller.author.check()['owned']\n"
               "            signatures = {key: {name: (list(value[0]), *value[1:])\n"
               "                for name, value in declared[key].items()} for key in ('imports', 'exports')}\n"
               "        contract = userviews_contract.inspect_object(raw, **signatures)", 1,
               'Inspect the full actual successor contract against its independently derived HIA source')
        change('inputs = common.prerequisites(image_path, transport_path)',
               'inputs = root_runtime.prerequisites(image_path, transport_path)', 1,
               'Require the genuine current103 image and all transport/stack gates')
        change('rows = common.source_records(image, proof)',
               'rows = root_runtime.source_records(image, proof)', 1)
        change('modules, seen = [original, oracle, old_caller, active_caller, userviews_contract], set()',
               'paths.add(ROOT / authored.CONTRACT)\n'
               '    paths.update(ROOT / name for name in authored.PINS)\n'
               '    modules, seen = [original, oracle, old_caller, active_caller, userviews_contract,\n'
               '                     root_runtime, authored], set()', 1)
        change('common.observer_view(image, proof)', 'root_runtime.observer_view(image, proof)', 1)
        change('    return dict(launch=launch, journal=journal, original_oracle_replayed=replay)',
               '    tail = root_runtime.active_context_tail(machine, view)\n'
               '    return dict(launch=launch, journal=journal, original_oracle_replayed=replay, **tail)', 1,
               'Reread and check all 40,960 context-tail bytes in each live or saved case')
        change("        report.update(totals(report['results']))",
               "        report.update(totals(report['results']))\n"
               "        report['complete_active_context_tail_bytes_compared'] = sum(\n"
               "            row['complete_active_context_tail_bytes_compared'] for row in report['case_bindings'])", 1)
        change("    integer(report.get('case_attempts'), 4, 'pio case attempts')",
               "    integer(report.get('case_attempts'), 4, 'pio case attempts')\n"
               "    integer(report.get('complete_active_context_tail_bytes_compared'), 4 * 40960,\n"
               "            'complete current103 PIO tail bytes')", 1)
    else:
        require(kind == 'test', 'Unknown PIO source kind')
        change('ordinary_fixtures.image_pair(', 'image_pair(', 2)
        change('for index in range(102):', 'for index in range(103):', 1)
        change('if index in (75, 101):', 'if index in (75, 102):', 1)
        change('subject.common.EXPORT', 'subject.root_runtime.EXPORT', 1)
        change("update(candidate_text=dict(contract=caller_contract),",
               "update(added_text=[dict(kind='ordinary'), dict(kind='owned', contract=caller_contract)],", 1)
        change("['native'][101]['relocations']", "['native'][102]['relocations']", 1)
        change("['candidate_text'].update(contract=", "['added_text'][1].update(contract=", 1)
        change("mock.patch.object(subject.common, 'prerequisites'",
               "mock.patch.object(subject.root_runtime, 'prerequisites'", 2)
        change('subject.common.observer_view(image, proof)', 'subject.root_runtime.observer_view(image, proof)', 1)
        change("             mock.patch.object(subject, '_observe', side_effect=observe):",
               "             mock.patch.object(subject, '_observe', side_effect=observe), \\\n"
               "             mock.patch.object(subject.root_runtime, 'active_context_tail', return_value={\n"
               "                 'complete_active_context_tail_bytes_compared': 40960,\n"
               "                 'complete_active_context_tail_sha256': subject.sha(bytes(40960))}) as tail:", 1)
        change("        self.assertTrue(bound['original_oracle_replayed'])",
               "        self.assertTrue(bound['original_oracle_replayed'])\n"
               "        tail.assert_called_once_with(machine, dict(executable={'image': image}))\n"
               "        self.assertEqual(bound['complete_active_context_tail_bytes_compared'], 40960)", 1)
        helper = '''def image_pair(root):
    """Explicit current103 structural specimen; never native qualification."""
    image, proof, image_path, proof_path = ordinary_fixtures.image_pair(root)
    image.update(schema=subject.root_runtime.IMAGE_SCHEMA, linked_object_count=103,
                 preserved_object_count=101, appended_object_count=2)
    for row in image['executable_binding']['images']:
        row['native'].append({})
    symbols = image['static_proofs']['physical_binding']['symbols']
    symbols[subject.root_runtime.EXPORT] = symbols.pop(subject.common.EXPORT)
    proof['schema'] = subject.root_runtime._owners()[1].SCHEMA
    bindings = proof['proof']['bindings']
    bindings['native_call_binding']['bridge']['target_symbol'] = subject.root_runtime.EXPORT
    bindings['native_callback_observe_binding']['next_native_export'] = subject.root_runtime.EXPORT
    bindings['native_anonymous_binding']['frame_export'] = subject.root_runtime.EXPORT
    subject.write_json(image_path, image)
    proof['image_report'] = subject.file_identity(image_path)
    subject.write_json(proof_path, proof)
    return image, proof, image_path, proof_path


'''
        change('def ancestor_fixture(root):', helper + 'def ancestor_fixture(root):', 1)
        extra = '''class Current103PioSpecificBoundaries(unittest.TestCase):
    def test_all_derivation_inputs_are_captured_with_exact_identities(self):
        with mock.patch.object(subject.root_runtime, 'source_records', return_value={}):
            rows = subject.source_records({}, {})
        for name, digest in subject.authored.PINS.items():
            self.assertIn(name, rows)
            self.assertEqual(rows[name]['sha256'], digest)
        self.assertIn(subject.authored.CONTRACT, rows)

    def test_complete_source_inverse_and_original_module_are_preserved(self):
        import disk_init_getcwd_owned_current_pio_runtime_support as retained
        before = dict(vars(retained))
        binding = subject.authored.check()
        self.assertTrue(binding['full_original_source_inverse'])
        self.assertEqual(binding['retained_existing_tests'], 19)
        self.assertEqual(binding['planned_guest_cases'], 4)
        self.assertEqual(binding['planned_syscalls'], 150)
        self.assertFalse(binding['actual_guest_qualified'])
        self.assertEqual(dict(vars(retained)), before)
        self.assertEqual(retained.SCHEMA, 'heptakernel.disk-init-getcwd-owned-current-pio-qualification.v1')

    def test_current103_observer_rejects_old_schema_count_and_bridge(self):
        with tempfile.TemporaryDirectory() as directory:
            image, proof, _, _ = image_pair(Path(directory))
            self.assertEqual(subject.root_runtime.observer_view(image, proof)['native_object_count'], 103)
            changed = copy.deepcopy(image)
            changed['schema'] = subject.common.current.SCHEMA
            with self.assertRaises(ValueError):
                subject.root_runtime.observer_view(changed, proof)
            changed = copy.deepcopy(image)
            changed['linked_object_count'] = 102
            with self.assertRaises(ValueError):
                subject.root_runtime.observer_view(changed, proof)
            changed = copy.deepcopy(proof)
            changed['proof']['bindings']['native_call_binding']['bridge']['target_symbol'] = subject.common.EXPORT
            with self.assertRaises(ValueError):
                subject.root_runtime.observer_view(image, changed)

    def test_full_tail_bytes_are_read_and_changed_last_byte_is_rejected(self):
        raw = bytes(122880)
        def reader(machine, symbols):
            def get(name, count):
                self.assertEqual((name, count), ('system_context', 122880))
                return raw
            return None, get
        view = dict(physical_binding={'symbols': {}})
        with mock.patch.object(subject.root_runtime.original, 'memory_reader', side_effect=reader):
            value = subject.root_runtime.active_context_tail({}, view)
            self.assertEqual(value['complete_active_context_tail_bytes_compared'], 40960)
            raw = bytes(122879) + b'X'
            with self.assertRaisesRegex(ValueError, 'tail'):
                subject.root_runtime.active_context_tail({}, view)


'''
        change("if __name__ == '__main__':", extra + "if __name__ == '__main__':", 1)
    require(invert(text, edits) == original, 'Complete PIO source inverse differs')
    ast.parse(text)
    return text, edits


def prepare(root=ROOT):
    root = Path(root)
    originals = {}
    for name, digest in PINS.items():
        raw = (root / name).read_bytes()
        require(sha(raw) == digest, 'Pinned PIO predecessor or current103 dependency changed: ' + name)
        originals[name] = raw.decode()
    files = {}
    movements = {}
    for name, target, kind in ((BASE, SUPPORT, 'support'), (BASE_TEST, TEST, 'test')):
        derived, edits = transform(originals[name], kind)
        files[target] = derived.encode()
        movements[target] = dict(original=name, original_sha256=PINS[name], edits=edits,
                                 derived_sha256=sha(files[target]), bytes=len(files[target]))
    old_functions = {n.name: ast.get_source_segment(originals[BASE], n)
                     for n in ast.parse(originals[BASE]).body if isinstance(n, ast.FunctionDef)}
    new_text = files[SUPPORT].decode()
    new_functions = {n.name: ast.get_source_segment(new_text, n)
                    for n in ast.parse(new_text).body if isinstance(n, ast.FunctionDef)}
    for name in UNCHANGED:
        normalized = new_functions[name].replace('current103', 'current102')
        require(normalized == old_functions[name], 'An original PIO workload/oracle check changed: ' + name)
    old_tests = [n.name for n in ast.walk(ast.parse(originals[BASE_TEST]))
                 if isinstance(n, ast.FunctionDef) and n.name.startswith('test_')]
    new_tests = [n.name for n in ast.walk(ast.parse(files[TEST]))
                 if isinstance(n, ast.FunctionDef) and n.name.startswith('test_')]
    require(len(old_tests) == 19 and set(old_tests) <= set(new_tests), 'Original PIO source tests were removed')
    files[ENTRY] = b"""#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
\"\"\"Explicit current103 entry for the unchanged four-case owned-PIO workload.\"\"\"
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parent))
from disk_init_path_stat_root_current_pio_runtime_support import main

if __name__ == '__main__':
    main()
"""
    contract = dict(schema=SCHEMA, original_sources=PINS, generated=movements,
                    unchanged_workload_functions=list(UNCHANGED), full_original_source_inverse=True,
                    retained_existing_tests=19, new_boundary_tests=4, planned_guest_cases=4,
                    planned_syscalls=150, new_context_tail_bytes_per_case=40960,
                    actual_guest_qualified=False, original_sources_modified=False,
                    original_oracle_globals_mutated=False, full_linux_acceptance='HOLD')
    files[CONTRACT] = encoded(contract)
    return files, contract


def check(root=ROOT):
    files, contract = prepare(root)
    for name, expected in files.items():
        require((Path(root) / name).read_bytes() == expected, 'Derived PIO source differs: ' + name)
    return {key: value for key, value in contract.items() if key not in ('generated',)}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    selection = parser.add_mutually_exclusive_group(required=True)
    selection.add_argument('--write', action='store_true')
    selection.add_argument('--check', action='store_true')
    args = parser.parse_args(argv)
    if args.write:
        files, _ = prepare()
        for name, raw in files.items():
            path = ROOT / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(raw)
    print(json.dumps(check(), sort_keys=True))


if __name__ == '__main__':
    main()
