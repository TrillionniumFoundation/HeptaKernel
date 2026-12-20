#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Preserve the original101 guest while binding its complete prerequisite inputs."""
from __future__ import annotations
import argparse
import ast
import hashlib
import json
from pathlib import Path
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Guest source preservation requires Python assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools')]
from check_disk_init_import_start_runtime_metadata_source import complete_ast

CURRENT = 'tests/test_disk_init_import_start_guest.py'
ORIGINAL_BLOB = '503d98bc46ccd0ccbc8951ad605def6fffc55d6d'
ORIGINAL_SHA256 = '4fb57e1e07191243fca16cfa6e04342db95a66f5163c29a7dd658f3bbf7f390a'
CURRENT_BLOB = '783af83a37e2c3cc2e4b64bb56e0a9a8f8ce1b50'
CURRENT_SHA256 = '65345b9c511ad900b59cb5cecc9c8676e61d8c545bc72712b9a46ae59b05ae69'
RETAINED = ('cases', 'source_contract', 'observe_request', 'run_process_case', 'admit_runtime', 'main')
ADDED_SOURCE_PATHS = '''def source_paths():
    """Freeze every prerequisite input, including the native transport harness."""
    paths = set(runtime.source_paths()) | set(normal.source_paths())
    paths |= set(transport.source_paths())
    paths |= runtime.native.component.python_closure([Path(__file__).resolve()])
    paths |= {ROOT / 'tools/disk_init_import_start_runtime.mk',
        ROOT / '.github/workflows/native-disk-init-import-start-normal.yml',
        ROOT / 'docs/native-disk-init-import-start-normal.md'}
    return sorted(paths)


'''
ADDED_SET_CHECK = "    assert set(report['source_inputs']) == {str(path.relative_to(ROOT)) for path in source_paths()}\n"
ORIGINAL_FREEZE = '''        paths = set(runtime.source_paths()) | set(normal.source_paths())
        paths |= runtime.native.component.python_closure([Path(__file__).resolve()])
        paths |= {ROOT / 'tools/disk_init_import_start_runtime.mk',
            ROOT / '.github/workflows/native-disk-init-import-start-normal.yml',
            ROOT / 'docs/native-disk-init-import-start-normal.md'}
        sources = {str(path.relative_to(ROOT)): identity(path) for path in sorted(paths)}
'''
CURRENT_FREEZE = '        sources = {str(path.relative_to(ROOT)): identity(path) for path in source_paths()}\n'
ALTERATIONS = (('', ADDED_SOURCE_PATHS), ('', ADDED_SET_CHECK), (ORIGINAL_FREEZE, CURRENT_FREEZE))


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def blob(raw):
    return hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()


def function(raw, name):
    matches = [node for node in ast.parse(raw).body if isinstance(node, ast.FunctionDef) and node.name == name]
    assert len(matches) == 1, name
    node = matches[0]
    return node, b''.join(raw.splitlines(keepends=True)[node.lineno - 1:node.end_lineno])


def restore_original(current):
    """Reverse only the three frozen prerequisite-closure edits."""
    restored = current.decode()
    for before, after in ALTERATIONS:
        assert restored.count(after) == 1, after
        restored = restored.replace(after, before)
    raw = restored.encode()
    assert len(raw) == 15146 and sha(raw) == ORIGINAL_SHA256 and blob(raw) == ORIGINAL_BLOB
    return raw


def compare(current):
    assert len(current) == 15400 and sha(current) == CURRENT_SHA256 and blob(current) == CURRENT_BLOB
    original = restore_original(current)
    retained = {}
    for name in RETAINED:
        old_node, old_bytes = function(original, name)
        new_node, new_bytes = function(current, name)
        assert old_bytes == new_bytes, name
        assert complete_ast(old_node) == complete_ast(new_node), name
        retained[name] = dict(bytes=len(old_bytes), sha256=sha(old_bytes),
            complete_AST_sha256=sha(complete_ast(old_node).encode()))
    current_tree, original_tree = ast.parse(current), ast.parse(original)
    assert [node.name for node in current_tree.body if isinstance(node, ast.FunctionDef)] == [
        name for node in original_tree.body if isinstance(node, ast.FunctionDef)
        for name in ([node.name, 'source_paths'] if node.name == 'cases' else [node.name])]
    return dict(schema='heptakernel.runtime102-retained-guest-source-preservation.v1', status='PASS',
        current_file_bytes=len(current), current_file_sha256=sha(current), current_git_blob=blob(current),
        recovered_original_file_bytes=len(original), recovered_original_file_sha256=sha(original),
        recovered_original_git_blob=blob(original), exact_original_whole_file_recovered=True,
        permitted_source_edits=3, retained_six_functions=retained,
        original_case_plan_observers_admission_and_main_unchanged=True,
        original_source_contract_unchanged=True, prerequisite_source_enumeration_extended=True,
        source_set_reread_strengthened=True, native_entries=0, guest_executions=0)


def check(root=ROOT):
    return compare((Path(root) / CURRENT).read_bytes())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    result = check()
    args.output.mkdir(parents=True, exist_ok=False)
    (args.output / 'report.json').write_text(json.dumps(result, sort_keys=True, indent=2) + '\n')
    print(json.dumps(result, sort_keys=True))


if __name__ == '__main__':
    main()
