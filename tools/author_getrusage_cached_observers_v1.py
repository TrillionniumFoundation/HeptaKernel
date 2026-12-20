#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Deterministically derive observers without editing their predecessors."""
from __future__ import annotations
import argparse
import ast
import hashlib
import json
from pathlib import Path
import sys
if sys.flags.optimize or not __debug__:
    raise SystemExit('Observer generation requires assertions')
ROOT = Path(__file__).resolve().parents[1]
SCHEMA = 'heptakernel.getrusage-cached-observers-generation.v1'
MANIFEST = 'compatibility/getrusage-cached-observers-v1.json'
METADATA_PATHS = (
    'tools/hia_import_heads_cache_v1.py',
    'tools/author_getrusage_cached_observers_v1.py', MANIFEST,
    'docs/native-getrusage-cached-observers-v1.md',
)
ORIGINALS = {
    'task_rusage_values_build_support': 'e482a66c29bb8208706643e44944ab18760c0d23a1d91e50424759ce5582c630',
    'task_getrusage_values_step_build_support': '491c448b5f0f2b42cac37512cdc962197ce9f60ec6154f7e0e35c81878d8351c',
    'task_getrusage_mapped_copyout_build_support': 'aaebc9aa2f23cb748b1ca78214042bbd054cab26912914df04a555750d24f821',
    'task_getrusage_frame_build_support': '77593e1a6976d5e6c23897e24750d293549ef213a4d73cd6ae2e40d43aaf27d5',
    'test_task_getrusage_mapped_copyout': 'bda43293562ad00855109109cae7346940b8e27645f28af2b745d825b607e8aa',
    'test_task_getrusage_frame': '567269b75ae421dd8656b12a16db448958feb7955fee82c6437bdb146ff19377',
    'test_task_getrusage_mapped_linux_reference': '11a7c2c504e269d6dfed2524d670dc367fcee1fc77ee11f705b0ebf18164c498',
    'test_task_getrusage_frame_linux_reference': '3d3c5d4e2ae2b2f6b36dff9301dd5ce5a51082c4ebfea74cfab149fccc2cf4ca',
}
REPORTS = {
    'task_rusage_values_build_support': 'heptakernel.task-rusage-values-native.v1',
    'task_getrusage_values_step_build_support': 'heptakernel.task-getrusage-values-step-native.v1',
    'task_getrusage_mapped_copyout_build_support': 'heptakernel.task-getrusage-mapped-copyout-native.v1',
    'task_getrusage_frame_build_support': 'heptakernel.task-getrusage-frame-native.v1',
    'test_task_getrusage_mapped_copyout': 'heptakernel.task-getrusage-mapped-copyout-host.v1',
    'test_task_getrusage_frame': 'heptakernel.task-getrusage-frame-host.v1',
    'test_task_getrusage_mapped_linux_reference': 'heptakernel.task-getrusage-mapped-linux-reference.v1',
    'test_task_getrusage_frame_linux_reference': 'heptakernel.task-getrusage-frame-linux-reference.v1',
}
DEPENDENCIES = {
    'task_getrusage_values_step_build_support': [('task_rusage_values_build_support', 'usage')],
    'task_getrusage_mapped_copyout_build_support': [('task_getrusage_values_step_build_support', 'provider')],
    'task_getrusage_frame_build_support': [('task_getrusage_mapped_copyout_build_support', 'mapped')],
    'test_task_getrusage_mapped_copyout': [('task_getrusage_mapped_copyout_build_support', 'native')],
    'test_task_getrusage_frame': [('task_getrusage_frame_build_support', 'native')],
    'test_task_getrusage_mapped_linux_reference': [('task_getrusage_mapped_copyout_build_support', 'native'), ('test_task_getrusage_mapped_copyout', 'host')],
    'test_task_getrusage_frame_linux_reference': [('task_getrusage_frame_build_support', 'native'), ('test_task_getrusage_frame', 'host'), ('test_task_getrusage_mapped_linux_reference', 'reference')],
}
EXTRA_OBSERVERS = {
    'task_getrusage_mapped_copyout_build_support': ('test_task_getrusage_mapped_copyout', 'test_task_getrusage_mapped_linux_reference'),
    'task_getrusage_frame_build_support': ('test_task_getrusage_frame', 'test_task_getrusage_frame_linux_reference'),
}
OLD_SET_PARSE = '''        raw=path.read_bytes();tree=ast.parse(raw,filename=str(path))
        names=set()
        for node in ast.walk(tree):
            if isinstance(node,ast.Import):
                names.update(alias.name.split(".")[0]for alias in node.names)
            elif isinstance(node,ast.ImportFrom)and node.level==0 and node.module:
                names.add(node.module.split(".")[0])
'''
NEW_SET_PARSE = '''        raw=path.read_bytes();names=set(import_cache.import_heads(path,raw,filename=str(path)))
'''
OLD_LIST_PARSE = '''        names = []
        for node in ast.walk(ast.parse(path.read_bytes())):
            if isinstance(node,ast.Import):names.extend(alias.name.split('.')[0] for alias in node.names)
            elif isinstance(node,ast.ImportFrom) and node.level==0 and node.module:names.append(node.module.split('.')[0])
'''
NEW_LIST_PARSE = '''        names = import_cache.import_heads(path,path.read_bytes())
'''


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def original_path(stem):
    assert stem in ORIGINALS
    return 'tests/' + stem + '.py'


def generated_path(stem):
    assert stem in ORIGINALS
    return 'tests/' + stem + '_cached_v1.py'


def stem_from_generated(path):
    assert path.startswith('tests/') and path.endswith('_cached_v1.py')
    stem = path[len('tests/'):-len('_cached_v1.py')]
    assert stem in ORIGINALS
    return stem


def generated_for(generated):
    stem = stem_from_generated(generated)
    return tuple(generated_path(s) for s in (stem, *EXTRA_OBSERVERS.get(stem, ())))


def originals_for(generated):
    return tuple(original_path(stem_from_generated(name)) for name in generated_for(generated))


def rules(stem):
    pairs = [('# SPDX-License-Identifier: GPL-2.0-only\n',
              '# SPDX-License-Identifier: GPL-2.0-only\n# Generated cached-observers.v1; predecessor: ' + original_path(stem) + '\n')]
    pairs += [(f'import {old} as {alias}\n', f'import {old}_cached_v1 as {alias}\n')
              for old, alias in DEPENDENCIES.get(stem, ())]
    schema = REPORTS[stem]
    pairs.append((schema, schema[:-3] + '.cached-observers.v1'))
    if stem in ('test_task_getrusage_mapped_copyout', 'test_task_getrusage_frame'):
        family = 'mapped' if stem.endswith('mapped_copyout') else 'frame'
        schema = 'heptakernel.getrusage-' + family + '-counter-prefix.v1'
        pairs.append((schema, schema[:-3] + '.cached-observers.v1'))
    if stem.endswith('_build_support'):
        line = 'from hia_link_views_support import abi_records\n'
        pairs.append((line, line + 'import hia_import_heads_cache_v1 as import_cache\n'))
        if stem == 'task_rusage_values_build_support':
            pairs.append((OLD_SET_PARSE, NEW_SET_PARSE))
            before = '    pending=[path for path in paths if path.suffix==".py"]\n'
            pairs.append((before, '    paths.update(import_cache.provenance_paths(ROOT,Path(__file__)))\n' + before))
            before = '    reparse={str(Path(__file__).resolve().relative_to(ROOT)),str(HOST.relative_to(ROOT))}\n'
            after = '    reparse={str(Path(__file__).resolve().relative_to(ROOT)),str(HOST.relative_to(ROOT)),"' + original_path(stem) + '"}\n'
            pairs.append((before, after))
            pairs.append(('    return dict(pinned_sources=pinned,', '    return dict(cached_observer=import_cache.generation_binding(ROOT,Path(__file__)),pinned_sources=pinned,'))
        else:
            pairs.append((OLD_LIST_PARSE, NEW_LIST_PARSE))
            before = '    pending, seen = list(paths), set()\n'
            pairs.append((before, '    paths.update(import_cache.provenance_paths(ROOT,Path(__file__)))\n' + before))
            host = {'task_getrusage_values_step_build_support': 'test_task_getrusage_values_step',
                    'task_getrusage_mapped_copyout_build_support': 'test_task_getrusage_mapped_copyout',
                    'task_getrusage_frame_build_support': 'test_task_getrusage_frame'}[stem]
            before = "              for name in ('tests/" + host + ".py','" + original_path(stem) + "')}\n"
            new_paths = [generated_path(stem)]
            if host in ORIGINALS:
                new_paths.append(generated_path(host))
            after = before.replace(")}\n", ',' + ','.join(repr(name) for name in new_paths) + ")}\n")
            pairs.append((before, after))
            pairs.append(('    return dict(source=identity(SOURCE),',
                          '    return dict(cached_observer=import_cache.generation_binding(ROOT,Path(__file__)),source=identity(SOURCE),'))
    return [dict(before=old, after=new, expected_occurrences=1) for old, new in pairs]


def unchanged_functions(original, generated, stem):
    left = {n.name: n for n in ast.parse(original).body if isinstance(n, (ast.FunctionDef, ast.ClassDef))}
    right = {n.name: n for n in ast.parse(generated).body if isinstance(n, (ast.FunctionDef, ast.ClassDef))}
    assert set(left) == set(right)
    allowed = {'source_paths', 'source_binding', 'verify_inputs'} if stem.endswith('_build_support') else {'initial_prefix'}
    rows = {}
    for name, node in left.items():
        if name in allowed:
            continue
        assert ast.dump(node, include_attributes=False) == ast.dump(right[name], include_attributes=False), (stem, name)
        before = ast.get_source_segment(original, node)
        after = ast.get_source_segment(generated, right[name])
        assert before == after, (stem, name)
        rows[name] = sha(before.encode())
    return rows


def render(root, stem):
    original = (root / original_path(stem)).read_bytes()
    assert sha(original) == ORIGINALS[stem], (original_path(stem), sha(original))
    text = original.decode()
    replacements = rules(stem)
    for row in replacements:
        assert text.count(row['before']) == row['expected_occurrences'], (stem, row['before'], text.count(row['before']))
        text = text.replace(row['before'], row['after'])
    output = text.encode()
    functions = unchanged_functions(original.decode(), text, stem)
    inverse = text
    for row in reversed(replacements):
        assert inverse.count(row['after']) == row['expected_occurrences'], (stem, 'inverse', row['after'])
        inverse = inverse.replace(row['after'], row['before'])
    assert inverse.encode() == original
    entry = dict(original=dict(path=original_path(stem), bytes=len(original), sha256=sha(original)),
                 generated=dict(path=generated_path(stem), bytes=len(output), sha256=sha(output)),
                 replacements=replacements, unchanged_functions=functions,
                 exact_reverse_reconstruction=True)
    return output, entry


def file_identity(root, name):
    path = root / name
    assert path.is_file() and not path.is_symlink() and path.resolve().is_relative_to(root)
    raw = path.read_bytes()
    return dict(path=name, bytes=len(raw), sha256=sha(raw))


def metadata(root):
    return {name: file_identity(root, name) for name in METADATA_PATHS if name != MANIFEST}


def manifest(root):
    entries = {generated_path(stem): render(root, stem)[1] for stem in ORIGINALS}
    return dict(schema=SCHEMA, metadata=metadata(root), observers=entries,
                cache='immutable raw-byte equality; import-head tuples only',
                original_files_modified=False, original_critical_AST_parses_retained=True,
                fresh_generated_critical_ASTs_added=True, native_oracle_or_case_changes=False)


def binding(root, generated_names):
    root = Path(root).resolve()
    saved = json.loads((root / MANIFEST).read_bytes())
    assert saved['schema'] == SCHEMA and saved['metadata'] == metadata(root)
    assert saved['original_files_modified'] is False
    assert saved['original_critical_AST_parses_retained'] is True
    assert saved['fresh_generated_critical_ASTs_added'] is True
    assert saved['native_oracle_or_case_changes'] is False
    rows = {}
    for name in generated_names:
        stem = stem_from_generated(name)
        expected, entry = render(root, stem)
        assert saved['observers'][name] == entry
        assert (root / name).read_bytes() == expected
        rows[name] = entry
    return dict(schema=SCHEMA, manifest=file_identity(root, MANIFEST),
                metadata=saved['metadata'], observers=rows)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, default=ROOT)
    parser.add_argument('--check', action='store_true')
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    assert args.check != args.write
    root = args.root.resolve()
    expected = manifest(root)
    encoded = (json.dumps(expected, indent=2, sort_keys=True) + '\n').encode()
    if args.write:
        for stem in ORIGINALS:
            (root / generated_path(stem)).write_bytes(render(root, stem)[0])
        (root / MANIFEST).write_bytes(encoded)
    assert (root / MANIFEST).read_bytes() == encoded
    result = binding(root, tuple(generated_path(stem) for stem in ORIGINALS))
    print(json.dumps(dict(status='PASS_GENERATED_BYTE_BINDING', observers=len(result['observers']),
                         original_files_modified=False, native_subject_calls=0), sort_keys=True))


if __name__ == '__main__':
    main()
