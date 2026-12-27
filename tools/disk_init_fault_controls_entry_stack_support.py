#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Explicit source adapters for the original syscall and fault control cohorts.

The original test files and validators remain immutable.  Complete test sources
are derived by exact, reversible replacements at the candidate admission and
source-inventory boundaries.  The original syscall mutations are unchanged.
Eight removed assembly CRx read/push controls have explicit native helper
read/store provenance counterparts; they are not native execution tests.
"""
from __future__ import annotations

import ast
import copy
import hashlib
import json
from pathlib import Path
import re
import shutil
import struct
import types

import disk_init_fault_controls_matrix_support as roles

ROOT = Path(__file__).resolve().parents[1]
require, identity, read = roles.require, roles.identity, roles.read_receipt
ORIGINALS = {
    'syscall': ('tests/test_disk_init_syscall_exit_stack.py',
                'b219e6f4ca8acd5709950dda8d96210677cf2b1da672af15738b4c159cfadc89'),
    'fault': ('tests/test_disk_init_fault_stack.py',
              '8fd04da196f9fbbfc4fd921bb09abe046a090aec32294203c3bce0acf973fc33'),
}
TARGETS = {'syscall': 'test-disk-init-syscall-exit-stack',
           'fault': 'test-disk-init-fault-stack'}
COUNTS = {'syscall': 57, 'fault': 40}
REPLACED = tuple(name for register in ('cr4', 'cr0', 'cr3', 'cr2') for name in
                 ('prefix-wrong-' + register + '-read',
                  'prefix-missing-' + register + '-push'))


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def snapshot_name(name):
    return sha(str(Path(name).resolve()).encode()) + '.source'


def write_json(path, value):
    Path(path).write_text(json.dumps(value, indent=2, sort_keys=True) + '\n')


def derive(kind, raw):
    """Every edit has a unique whole-text match and a complete exact inverse."""
    require(kind in ORIGINALS and sha(raw) == ORIGINALS[kind][1],
            'Original entry-stack source identity differs')
    text = raw.decode('utf-8')
    changes = []

    def change(label, before, after, count=1):
        nonlocal text
        require(before != after and text.count(before) == count,
                'Source edit boundary differs: ' + label)
        text = text.replace(before, after)
        changes.append(dict(label=label, before=before, after=after, count=count))

    if kind == 'syscall':
        change('candidate-admission',
            "        built=runtime.verify_runtime(runtime_report)\n"
            "        native=built['native']\n"
            "        runtime_count,required_callback_kind={loader_owner.SCHEMA:(100,'legacy'),\n"
            "            dispatch_owner.SCHEMA:(101,'native-dispatch')}[native['schema']]\n"
            "        assert built['native_linked_object_count']==native['linked_object_count']==runtime_count\n"
            "        assert callback_kind==required_callback_kind\n",
            "        built=_admit_candidate(runtime_report)\n"
            "        assert built['native_linked_object_count']==102\n"
            "        assert callback_kind=='native-dispatch'\n")
        change('distinct-schema', "SCHEMA='heptakernel.disk-init-syscall-exit-stack-controls.v2'",
            "SCHEMA='heptakernel.disk-init-fault-controls-syscall-cohort.v1'")
        change('source-paths-absolute', 'str(path.relative_to(ROOT))', 'str(path.resolve())', 2)
        change('snapshot-output-path', "output/'inputs'/name", "output/'inputs'/_snapshot_name(name)", 2)
    else:
        change('candidate-admission', '        baseline_runtime = runtime.verify_runtime(runtime_report)',
            '        baseline_runtime = _admit_candidate(runtime_report)')
        change('candidate-fault-checker', 'import check_disk_init_fault_stack as fault',
            'fault = _candidate_fault_checker')
        change('distinct-schema', "SCHEMA = 'heptakernel.disk-init-fault-stack-controls.v2'",
            "SCHEMA = 'heptakernel.disk-init-fault-controls-fault-cohort.v1'")
        change('sequential-capture-peak',
            "            176 + baseline['fatal_transitive_bound_bytes'], baseline['publication_maximum_stack_bytes'])",
            "            176 + baseline['fatal_transitive_bound_bytes'], baseline['publication_maximum_stack_bytes'],\n"
            "            baseline['controls_maximum_stack_bytes'])")
        change('complete-candidate-prefix-size', "assert baseline['fatal_prefix']['bytes'] == 82",
            "assert baseline['fatal_prefix']['bytes'] == 103")
        change('removed-assembly-control-mapping',
            "            for register in ('cr4', 'cr0', 'cr3', 'cr2'):\n"
            "                at, raw = part('read_' + register)\n"
            "                other = bytes.fromhex('0f 20 d8' if register == 'cr2' else '0f 20 d0')\n"
            "                patch('prefix-wrong-' + register + '-read', at, other, before=raw)\n"
            "                at, raw = part('push_' + register)\n"
            "                patch('prefix-missing-' + register + '-push', at, b'\\x90', before=b'\\x50')\n",
            "            controls.extend(_native_capture_controls(output, executable, physical))\n")
        change('retain-publisher-cohort', "if capture_kind == fault.CAPTURE_KINDS[1]:",
            "if capture_kind in fault.CAPTURE_KINDS[1:]:")
        change('retain-full-cohort-size',
            "expected_controls = 40 if capture_kind == fault.CAPTURE_KINDS[1] else 32",
            "expected_controls = 40 if capture_kind in fault.CAPTURE_KINDS[1:] else 32")
        change('source-paths-absolute', 'str(path.relative_to(ROOT))', 'str(path.resolve())', 2)
        change('snapshot-output-path', "output / 'inputs' / name",
            "output / 'inputs' / _snapshot_name(name)", 2)
    change('accurate-admission-attribution', 'original_runtime_verified=True',
        'candidate_runtime_verified=True')
    derived = text.encode()
    inverse = text
    for entry in reversed(changes):
        require(inverse.count(entry['after']) == entry['count'],
                'Ambiguous source inverse: ' + entry['label'])
        inverse = inverse.replace(entry['after'], entry['before'])
    require(inverse.encode() == raw, 'Complete original source was not recovered')
    compile(derived, '<entry-stack-derived-' + kind + '>', 'exec')
    return derived, dict(kind=kind, original_sha256=sha(raw), original_bytes=len(raw),
        derived_sha256=sha(derived), derived_bytes=len(derived), changes=changes,
        complete_original_inverse=True, original_main_executed=False,
        original_source_files_changed=False, original_validator_functions_replaced=False,
        unchanged_mutation_controls=57 if kind == 'syscall' else 32,
        explicitly_mapped_native_helper_controls=0 if kind == 'syscall' else 8)


def select(report_path):
    candidate, matrix, built, selection = roles.select(report_path)
    observers = {}
    for kind, (name, digest) in ORIGINALS.items():
        path = candidate.BASELINE_ROOT / name
        raw = path.read_bytes()
        require(sha(raw) == digest and raw == (ROOT / name).read_bytes(),
                'Original control cohort changed: ' + kind)
        observers[kind] = identity(path)
    checker = roles.load_module('_entry_stack_candidate_fault_checker', candidate.CHECKER)
    require(checker.original is candidate.runtime.syscall_exit_stack.image_binding and
            checker.boot_stack is candidate.runtime.boot_stack,
            'Candidate fault and original syscall checker roots differ')
    # This is the actual candidate report, not an original101-shaped envelope.
    require(built['stack_proofs']['syscall']['native_regions'] ==
            built['stack_proofs']['fault']['native_regions'] == 102,
            'Complete candidate proofs omitted an object')
    return candidate, matrix, built, checker, dict(runtime_selection=selection,
        original_observers=observers, candidate_fault_checker=identity(candidate.CHECKER),
        original_main_executed=False, original_make_recipe_executed=False,
        original_verifier_used_on_candidate=False, candidate_native_objects=102)


def helper_binding(checker, executable, helper):
    """Compare the complete no-relocation helper text to its qualified object."""
    stack = checker.boot_stack
    obj = stack.elf(read(helper['object']))
    expected = obj['sections']['.text']['data']
    require(helper['text_bytes'] == len(expected) and helper['relocations'] == [],
            'Qualified helper has changed geometry or relocations')
    for index, key in enumerate(('linked', 'image')):
        parsed = stack.elf(read(executable[key]))
        rows = executable['executable_binding']['images'][index]['native']
        found = [row for row in rows if checker.CONTROLS_EXPORT in row['exports']]
        require(len(found) == 1 and found[0]['text_base'] == helper['text_base'] and
                found[0]['text_bytes'] == len(expected), 'Qualified helper inventory changed')
        actual = checker.section_bytes(parsed, helper['text_base'], len(expected))
        if actual != expected:
            raise stack.ProofError('HIA control helper differs from complete qualified native object')
    return expected


def native_capture_catalog(checker, executable):
    rows = executable['executable_binding']['images'][0]['native']
    selected = [row for row in rows if checker.CONTROLS_EXPORT in row['exports']]
    require(len(selected) == 1, 'Native capture helper is not unique')
    row = selected[0]
    helper = dict(object=identity(row['path']), text_base=row['text_base'],
                  text_bytes=row['text_bytes'], relocations=row['relocations'])
    raw = helper_binding(checker, executable, helper)
    instructions = list(checker.boot_stack.decode(raw, row['text_base'],
                        Path(shutil.which('objdump')).resolve()).values())
    reads = [(i, instruction) for i, instruction in enumerate(instructions)
             if instruction.operation == 'mov' and re.search(r'\bcr[0234]\b', instruction.operands)]
    require(len(reads) == 4 and [re.search(r'\bcr[0234]\b', ins.operands).group()
            for _, ins in reads] == ['cr4', 'cr0', 'cr3', 'cr2'],
            'Actual helper control-register reads differ')
    result = []
    store_pattern = re.compile(r'^DWORDPTR\[(?:r(?:ax|bx|cx|dx|si|di)|r(?:[89]|1[0-5]))\],'
                               r'(?:e(?:ax|bx|cx|dx|si|di)|r(?:[89]|1[0-5])d)$')
    for number, (index, instruction) in enumerate(reads):
        register = re.search(r'\bcr[0234]\b', instruction.operands).group()
        end = reads[number + 1][0] if number < 3 else len(instructions)
        stores = [ins for ins in instructions[index + 1:end] if ins.operation == 'mov' and
                  store_pattern.fullmatch(ins.operands.replace(' ', ''))]
        require(len(stores) == 2, 'Expected both native dword stores for ' + register)
        before = bytes(instruction.raw)
        require(len(before) in (3, 4) and before[-3:-1] == bytes.fromhex('0f20'),
                'Actual control-read encoding differs')
        other = 3 if register == 'cr2' else 2
        after = before[:-1] + bytes([(before[-1] & 0xc7) | other << 3])
        result.append(dict(name='prefix-wrong-' + register + '-read',
            mapping='assembly-control-read-to-native-control-read', register=register,
            patches=[(instruction.address, before, after)]))
        result.append(dict(name='prefix-missing-' + register + '-push',
            mapping='assembly-control-push-to-both-native-dword-stores', register=register,
            patches=[(ins.address, bytes(ins.raw), b'\x90' * len(ins.raw)) for ins in stores]))
    require(tuple(row['name'] for row in result) == REPLACED, 'Native capture mapping incomplete')
    return helper, result


def native_capture_controls(module, checker, output, executable, physical):
    helper, catalog = native_capture_catalog(checker, executable)
    controls = []
    for item in catalog:
        changed = module.changed_images(output, item['name'], executable, item['patches'])
        directory = output / item['name']
        module.write_json(directory / 'physical-binding.json', physical)
        try:
            helper_binding(checker, changed, helper)
        except checker.boot_stack.ProofError as error:
            observed = str(error)
        else:
            raise ValueError('Changed native capture helper accepted')
        result = dict(name=item['name'], status='REJECT', reason=observed,
            stage='complete-qualified-helper-text-binding', mapping=item['mapping'],
            control_register=item['register'], original_assembly_mutation_executed=False,
            native_helper_executed=False, altered_image_executions=0,
            changed_images_executed=0, qemu_boots=0,
            image_identities_refreshed=True, native_loaded_hashes_refreshed=True,
            complete_qualified_helper=helper, complete_helper_text_compared=True,
            images={key: changed[key] for key in ('linked', 'image')},
            physical_binding=identity(directory / 'physical-binding.json'),
            copied_executable=identity(directory / 'executable.json'),
            patch_manifest=identity(directory / 'patches.json'))
        module.write_json(directory / 'result.json', result)
        controls.append(result)
    return controls


def load_derived(kind, candidate, built, checker, selection, directory):
    original = selection['original_observers'][kind]
    derived, contract = derive(kind, read(original))
    directory.mkdir(parents=True, exist_ok=False)
    source = directory / ('derived-' + kind + '.py')
    source.write_bytes(derived)
    write_json(directory / 'derivation.json', contract)
    module = types.ModuleType('_candidate_entry_stack_' + kind)
    # Relative source traversal stays rooted at the immutable original source.
    # The actual derived bytes and exact edit contract have separate identities.
    module.__file__ = original['path']

    def admit(path):
        require(identity(path) == selection['runtime_selection']['runtime_report'],
                'Candidate admission requested another report')
        require(roles.strict_json(read(selection['runtime_selection']['runtime_report'])) == built,
                'Candidate report changed after complete selection')
        for key in ('linked', 'image'):
            read(built['executable'][key])
        return built

    module.__dict__.update(_admit_candidate=admit, _snapshot_name=snapshot_name,
                          _candidate_fault_checker=checker)
    module.__dict__['_native_capture_controls'] = lambda output, executable, physical: \
        native_capture_controls(module, checker, output, executable, physical)
    exec(compile(derived, str(source), 'exec'), module.__dict__)
    require(module.runtime is candidate.runtime and module.stack is candidate.runtime.boot_stack,
            'Derived control cohort imported another baseline')
    if kind == 'syscall':
        require(module.proof is candidate.runtime.syscall_exit_stack,
                'Derived syscall controls changed their validator')
    else:
        require(module.fault is checker, 'Derived fault controls changed their candidate validator')
    return module, dict(source=identity(source), contract=identity(directory / 'derivation.json'),
                       original=original, scope=contract)


def execute_cohorts(candidate, built, checker, selection, output):
    results = {}
    for kind in ORIGINALS:
        module, derived = load_derived(kind, candidate, built, checker, selection, output / ('source-' + kind))
        if kind == 'syscall':
            report = module.run_controls(selection['runtime_selection']['runtime_report']['path'],
                output / kind, callback_kind='native-dispatch')
        else:
            report = module.run_controls(selection['runtime_selection']['runtime_report']['path'],
                output / kind, capture_kind=checker.CAPTURE_KINDS[2])
        require(report['status'] == 'PASS' and report['rejection_controls'] == COUNTS[kind] and
                report['candidate_runtime_verified'] is True, 'Entry-stack cohort incomplete')
        results[kind] = dict(target=TARGETS[kind], report=identity(output / kind / 'report.json'),
            derivation=derived, controls=report['rejection_controls'],
            names=[row['name'] for row in report['controls']],
            maximum_stack_bytes=report['maximum_stack_bytes'],
            required_stack_bytes=report['required_stack_bytes'],
            reserved_stack_bytes=report['reserved_stack_bytes'])
    return results


def inventory(output, excluded=('report.json',)):
    return {str(path.relative_to(output)): identity(path) for path in sorted(output.rglob('*'))
            if path.is_file() and str(path.relative_to(output)) not in excluded}


def normalize_json(value, old, new):
    if isinstance(value, str):
        return value.replace(str(old), str(new))
    if type(value) is list:
        return [normalize_json(item, old, new) for item in value]
    if type(value) is dict:
        return {normalize_json(k, old, new): normalize_json(v, old, new) for k, v in value.items()}
    return value
