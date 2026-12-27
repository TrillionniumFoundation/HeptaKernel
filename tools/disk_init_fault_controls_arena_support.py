#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind arena fixtures to actual runtime102 objects and the complete old oracle.

The original observer stays immutable.  Source derivation changes admission,
source snapshot destinations and report attribution only.  Its entire case
catalog, expectations, image checker and inline raw-record oracle are kept.
"""
from __future__ import annotations

import ast
import copy
import hashlib
from pathlib import Path
import textwrap
import types

import disk_init_fault_controls_matrix_support as roles

ROOT = Path(__file__).resolve().parents[1]
ORIGINAL = 'tests/test_disk_init_arena_entry.py'
ORIGINAL_SHA256 = '921527922e0733c7904a78327f960337cdcf5665f87a3f6fb6a1a512ae3fead8'
SCHEMA = 'heptakernel.disk-init-fault-controls-arena-boundaries.v1'
require, identity, read = roles.require, roles.identity, roles.read_receipt


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def snapshot_name(name):
    return sha(str(Path(name).resolve()).encode()) + '.source'


def original_parts(raw):
    require(sha(raw) == ORIGINAL_SHA256, 'Original arena source identity differs')
    text = raw.decode('utf-8')
    functions = {}
    for node in ast.parse(text).body:
        if isinstance(node, ast.FunctionDef) and node.name in ('cases', 'expected', 'image_binding'):
            functions[node.name] = ast.get_source_segment(text, node).encode()
    require(set(functions) == {'cases', 'expected', 'image_binding'}, 'Original arena functions differ')
    start = '                assert len(raw) == 16 + len(rows) * STRIDE\n'
    end = "                report['results'].append(dict(profile=profile, board=board, status='PASS',\n"
    require(text.count(start) == text.count(end) == 1, 'Complete inline arena oracle boundary differs')
    oracle = text[text.index(start):text.index(end)]
    saved = ('def observe_saved(raw, rows, profile, limit, symbols):\n' +
             textwrap.indent(textwrap.dedent(oracle), '    ') +
             '    return observations\n').encode()
    return functions, oracle.encode(), saved


def derive(raw):
    functions, oracle, saved = original_parts(raw)
    text = raw.decode('utf-8')
    changes = []

    def change(label, before, after, count=1):
        nonlocal text
        require(before != after and text.count(before) == count,
                'Arena derivation boundary differs: ' + label)
        text = text.replace(before, after)
        changes.append(dict(label=label, before=before, after=after, count=count))

    change('candidate-admission', '        built = runtime.verify_runtime(args.runtime_report)',
           '        built = _admit_candidate(args.runtime_report)')
    change('actual-retained-candidate-objects',
           "        original = {key: built['native']['standalone'][key] for key in ('gs', 'setup')}",
           '        original = _candidate_objects()')
    change('candidate-final-verification', '        runtime.verify_runtime(built)',
           '        _verify_candidate(built)')
    change('distinct-schema', "schema='heptakernel.disk-init-arena-entry-boundaries.v1'",
           "schema='" + SCHEMA + "'")
    change('candidate-object-attribution', 'same_arena_owner_objects_as_default_runtime=True',
           'same_arena_owner_objects_as_candidate_runtime=True')
    change('absolute-source-inventory', 'str(p.relative_to(ROOT))', 'str(p.resolve())')
    change('contained-source-snapshots', "args.output / 'inputs' / name",
           "args.output / 'inputs' / _snapshot_name(name)", 2)
    change('retain-complete-profile-object-records',
           "            observer, linked, image = (directory / name for name in ('collector.o', 'guest.elf', 'guest32.elf'))",
           "            report.setdefault('native_profiles', {})[profile] = objects\n"
           "            observer, linked, image = (directory / name for name in ('collector.o', 'guest.elf', 'guest32.elf'))")
    derived = text.encode()
    require(oracle in derived and all(body in derived for body in functions.values()),
            'Original complete arena oracle or case/image functions changed')
    inverse = text
    for row in reversed(changes):
        require(inverse.count(row['after']) == row['count'], 'Ambiguous arena source inverse')
        inverse = inverse.replace(row['after'], row['before'])
    require(inverse.encode() == raw, 'Arena source inverse did not recover every original byte')
    compile(derived, '<derived-arena-observer>', 'exec')
    compile(saved, '<complete-arena-saved-oracle>', 'exec')
    return derived, saved, dict(original_sha256=sha(raw), original_bytes=len(raw),
        derived_sha256=sha(derived), derived_bytes=len(derived), changes=changes,
        unchanged_functions={name: dict(bytes=len(body), sha256=sha(body)) for name, body in functions.items()},
        original_inline_oracle=dict(bytes=len(oracle), sha256=sha(oracle)),
        saved_oracle=dict(bytes=len(saved), sha256=sha(saved)), complete_original_inverse=True,
        complete_original_oracle_preserved=True, original_main_executed=False,
        original_source_files_changed=False, original_validator_functions_replaced=False)


def bind_objects(candidate, built):
    """Compare complete retained objects to both actual loaded image forms."""
    base = roles.strict_json(read(built['baseline']['report']))
    require(base['native_linked_object_count'] == 101, 'Original baseline count changed')
    objects = {key: copy.deepcopy(base['native']['standalone'][key]) for key in ('gs', 'setup')}
    result = {}
    for key, owner in objects.items():
        receipt = identity(owner['path'])
        require(receipt['sha256'] == owner['object_sha256'], 'Arena owner object changed')
        raw = read(receipt)
        parsed = candidate.runtime.elf(raw)
        text = parsed['sections']['.text']['data']
        require(not any(row['size'] for row in parsed['sections'].values() if row['type'] in (4, 9)),
                'Arena owner acquired a relocation')
        require(owner['export'] in parsed['symbols'], 'Arena owner export missing')
        images = []
        for index, image_key in enumerate(('linked', 'image')):
            rows = built['executable']['executable_binding']['images'][index]['native']
            matches = [row for row in rows if row['path'] == receipt['path']]
            relation = 'same-path'
            if not matches:
                matches = [row for row in rows if row['object_sha256'] == receipt['sha256']]
                relation = 'identical-whole-object-copy'
            require(len(matches) == 1, 'Arena owner missing or ambiguous in candidate')
            row = matches[0]
            image_object = identity(row['path'])
            require(read(image_object) == raw and image_object['sha256'] == row['object_sha256'] == receipt['sha256'],
                    'Arena component and actual candidate objects differ')
            require(row['relocations'] == [] and row['text_bytes'] == len(text) and
                    row['original_text_sha256'] == row['loaded_text_sha256'] == sha(text) and
                    owner['export'] in row['exports'], 'Arena owner native inventory differs')
            image = candidate.runtime.elf(read(built['executable'][image_key]))
            require(candidate.section_bytes(image, row['text_base'], len(text)) == text,
                    'Complete arena provider text differs in candidate image')
            require(image['symbols'][owner['export']]['value'] == row['exports'][owner['export']] ==
                    row['text_base'] + parsed['symbols'][owner['export']]['value'],
                    'Arena provider export binding changed')
            images.append(dict(image=built['executable'][image_key], candidate_object=image_object,
                object_relation=relation, loaded=row, complete_object_bytes_compared=len(raw),
                complete_loaded_text_bytes_compared=len(text)))
        for name in ('source', 'compiler', 'native'):
            read(owner[name])
        result[key] = dict(original_object=receipt, candidate_images=images)
    return objects, result


def select(report_path):
    candidate, matrix, built, runtime_selection = roles.select(report_path)
    original = candidate.BASELINE_ROOT / ORIGINAL
    raw = original.read_bytes()
    require(sha(raw) == ORIGINAL_SHA256 and raw == (ROOT / ORIGINAL).read_bytes(),
            'Original arena consumer differs from pinned source')
    objects, bindings = bind_objects(candidate, built)
    selection = dict(runtime_selection=runtime_selection, original_observer=identity(original),
        actual_candidate_owner_bindings=bindings, original_main_executed=False,
        original_make_recipe_executed=False, original_verifier_used_on_candidate=False,
        original_validator_functions_replaced=False, candidate_native_objects=102,
        candidate_image_boots=0, arena_provider_profile_calls=98, legacy_profile_control_calls=98)
    return candidate, matrix, built, objects, selection


def load_derived(candidate, built, objects, selection, directory=None):
    original = selection['original_observer']
    derived, saved, contract = derive(read(original))
    if directory is not None:
        directory.mkdir(parents=True, exist_ok=False)
        (directory / 'derived-arena.py').write_bytes(derived)
        (directory / 'saved-oracle.py').write_bytes(saved)
        write_json(directory / 'derivation.json', contract)
    module = types.ModuleType('_fault_controls_derived_arena')
    module.__file__ = original['path']

    def admit(path):
        require(identity(path) == selection['runtime_selection']['runtime_report'] and
                roles.strict_json(read(selection['runtime_selection']['runtime_report'])) == built,
                'Arena candidate report changed during admission')
        return built

    def verify(value):
        require(value == built and candidate.verify(value, rerun_stack=True, rerun_baseline=True) == built,
                'Arena candidate complete final verification differs')
        require(bind_objects(candidate, built)[1] == selection['actual_candidate_owner_bindings'],
                'Arena owner binding changed during execution')
        return built

    module.__dict__.update(_admit_candidate=admit, _verify_candidate=verify,
        _candidate_objects=lambda: copy.deepcopy(objects), _snapshot_name=snapshot_name)
    exec(compile(derived, '<derived-arena-observer>', 'exec'), module.__dict__)
    require(module.runtime is candidate.runtime, 'Derived arena observer imported another runtime')
    require(len(module.cases()) == 49, 'Complete arena case catalog changed')
    exec(compile(saved, '<complete-arena-saved-oracle>', 'exec'), module.__dict__)
    return module, dict(derived=derived, saved=saved, contract=contract)


def write_json(path, value):
    import json
    Path(path).write_text(json.dumps(value, indent=2, sort_keys=True) + '\n')


def census(directory, exclude=()):
    directory = Path(directory).resolve()
    result = {}
    for path in sorted(directory.rglob('*')):
        require(not path.is_symlink(), 'Arena evidence contains a symbolic link')
        if path.is_file() and path.relative_to(directory).as_posix() not in exclude:
            result[path.relative_to(directory).as_posix()] = identity(path)
    return result


def oracle_controls(module, raw, rows, profile, limit, symbols):
    """Mutate actual saved observations; no mutant is executed in a guest."""
    require(module.observe_saved(raw, rows, profile, limit, symbols) is not None,
            'Complete original arena oracle rejected the original trace')
    controls = [('truncated-record', None, None), ('signature', 0, 1), ('record-count', 8, 1)]
    controls.extend(('argument-' + str(i), 16 + 8 * i, 1) for i in range(5))
    controls += [('status', 16 + 40, 1), ('interrupt-flag', 16 + 49, 2), ('caller-stack', 16 + 56, 1)]
    controls.extend(('msr-' + str(i), 16 + 64 + i * 8, 1) for i in range(6))
    controls.extend(('callee-register-' + str(i), 16 + 112 + i * 8, 1) for i in range(6))
    controls.extend(('subject-or-guard-byte-' + str(i), 16 + 160 + i, 1) for i in range(104))
    rejected = []
    for name, offset, mask in controls:
        changed = bytearray(raw)
        if offset is None:
            changed.pop()
        else:
            changed[offset] ^= mask
        try:
            module.observe_saved(bytes(changed), rows, profile, limit, symbols)
        except AssertionError:
            rejected.append(dict(name=name, status='REJECT', offset=offset, xor_mask=mask,
                mutated_raw_sha256=sha(changed), new_guest_executions=0))
        else:
            raise ValueError('Complete saved arena oracle accepted changed field: ' + name)
    require(len(rejected) == 127, 'Saved arena oracle control inventory changed')
    return rejected
