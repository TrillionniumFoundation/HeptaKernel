#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Prove the original50 metadata controls survive the explicit101 adaptation."""
from __future__ import annotations
import argparse
import ast
import hashlib
import inspect
import json
from pathlib import Path
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Metadata source comparison requires assertions')

ROOT = Path(__file__).resolve().parents[1]
ORIGINAL = 'tests/test_disk_init_boot_observe_runtime_binding.py'
CURRENT = 'tests/test_disk_init_import_start_runtime_metadata.py'
BASELINE_COMMIT = '0dd3fbc2d05a983ae868e91373863bc2bb5ec49a'
ORIGINAL_BLOB = '2e014953763e384cda3ff4a85374d19a2161dd76'
ORIGINAL_SHA256 = '7a4422fb801209f29b814ad13fbd7075d0666820556302ffc8190c555ba3a699'
ORIGINAL_FUNCTION_SHA256 = '4e17c1c952a92ffe06671edab570344f30c010ad0bca1bcfd90f467ecfd3d351'
ORIGINAL_AST_SHA256 = '0171171176b6d487d6b26b40af29939455afe959d31e5e6f0330486cd2eb0c15'

# Each replacement occurs exactly once. Reversing this finite list must recover
# the entire original function, byte for byte and as a complete AST.
ALTERATIONS = (
    ('def metadata_controls(layer,previous,paths,images,output,controls):',
     'def metadata_controls(current,layer,previous,paths,images,output,controls):'),
    ('before=len(controls);inputs=owner.bootcall_inputs(layer)',
     'before=len(controls);inputs=current_owner.bootcall_inputs(current)'),
    ("observed['metadata_records'],observed['external_call_sites'])==(100,3,2656,8,5)",
     "observed['metadata_records'],observed['external_call_sites'])==(101,3,2656,8,5)"),
    ('owner.boot_observe_graph_text_binding(layer,image)[owner.EXPORT]',
     'owner.boot_observe_graph_text_binding(layer,image,object_inputs=inputs)[owner.EXPORT]'),
    ('owner.boot_observe_graph_text_binding(layer,parsed)',
     'owner.boot_observe_graph_text_binding(layer,parsed,object_inputs=inputs)'),
    ('owner.boot_observe_graph_text_binding(changed,images[0])',
     'owner.boot_observe_graph_text_binding(changed,images[0],object_inputs=changed_observer_inputs(current,changed))'),
    ('changed[key].pop()', 'changed[key].pop(99)'),
    ('changed[key].append(changed[key][-1])', 'changed[key].append(changed[key][99])'),
    ('owner._resolved_bootcall_inputs(layer,changed)',
     'current_owner._resolved_bootcall_inputs(current,changed)'),
    ("'explicit100-input-custody'", "'explicit101-input-custody-retaining-observer99'"),
)
HELPERS = ('reject', 'patch_file', 'patch_text', 'section_header_field', 'symbol_entry_field')


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def complete_ast(node):
    """Keep the original complete-field serialization across Python versions.

    Python 3.13 added an option whose default omits empty fields. The original
    pin includes those fields, so request them explicitly where supported.
    Unknown fields still enter the dump and therefore still change its pin.
    """
    options = {'include_attributes': False}
    if 'show_empty' in inspect.signature(ast.dump).parameters:
        options['show_empty'] = True
    return ast.dump(node, **options)


def function(raw, name):
    tree = ast.parse(raw)
    matches = [node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == name]
    assert len(matches) == 1, name
    node = matches[0]
    body = b''.join(raw.splitlines(keepends=True)[node.lineno-1:node.end_lineno])
    return node, body


def original_case_names():
    names = []
    for prefix in ('64', '32'):
        names.append(prefix + '-observer-text')
        names.extend(prefix + '-ordinary-' + name for name in ('magic', 'record-count', 'record-contract', 'event-type'))
        names.extend(prefix + '-ordinary-section-' + name for name in ('type', 'flags', 'alignment', 'unknown-tail', 'truncated-tail'))
        names.extend(prefix + '-export-' + name for name in ('size', 'info', 'other', 'value'))
        names.extend((prefix + '-ordinary-extra-record', prefix + '-bootcall-tail'))
    names.extend('raw-ordinary-' + name for name in ('kind', 'arity', 'result', 'effects', 'view-readonly',
        'event-narrow', 'value-narrow', 'import-call-count', 'contract'))
    names.extend('bootcall-input-' + name for name in ('missing-schema', 'wrong-schema', 'unknown-field',
        'omitted-current-tail', 'duplicate-current-tail', 'reordered-original-prefix',
        'changed-original-digest', 'reordered-original-callers'))
    names.append('retained99-prefix-order')
    assert len(names) == len(set(names)) == 50
    return names


def compare(original, current):
    assert sha(original) == ORIGINAL_SHA256
    assert hashlib.sha1(b'blob ' + str(len(original)).encode() + b'\0' + original).hexdigest() == ORIGINAL_BLOB
    old_node, old = function(original, 'metadata_controls')
    new_node, new = function(current, 'metadata_controls')
    assert sha(old) == ORIGINAL_FUNCTION_SHA256
    old_ast = complete_ast(old_node)
    assert sha(old_ast.encode()) == ORIGINAL_AST_SHA256
    expected = old.decode()
    evidence = []
    for before, after in ALTERATIONS:
        assert expected.count(before) == 1, before
        expected = expected.replace(before, after)
        evidence.append(dict(before=before, after=after, occurrences=1))
    assert new.decode() == expected, 'Unlisted change to the complete original50-control function'
    restored = new.decode()
    for before, after in reversed(ALTERATIONS):
        assert restored.count(after) == 1, after
        restored = restored.replace(after, before)
    assert restored.encode() == old
    restored_node, restored_bytes = function(restored.encode(), 'metadata_controls')
    assert restored_bytes == old
    assert complete_ast(restored_node) == old_ast
    tree = ast.parse(current)
    for name in HELPERS:
        aliases = [node for node in tree.body if isinstance(node, ast.Assign)
            and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name)
            and node.targets[0].id == name]
        assert len(aliases) == 1
        assert complete_ast(aliases[0].value) == complete_ast(
            ast.parse('prior.' + name, mode='eval').body)
    helpers = {}
    for name in HELPERS:
        node, body = function(original, name)
        helpers[name] = dict(sha256=sha(body), ast_sha256=sha(complete_ast(node).encode()))
    return dict(schema='heptakernel.import-start-metadata-source-equivalence.v1', status='PASS_SOURCE_ONLY',
        baseline_commit=BASELINE_COMMIT, original_file_git_blob=ORIGINAL_BLOB,
        original_file_sha256=sha(original), original_function_sha256=sha(old),
        original_function_ast_sha256=sha(old_ast.encode()), current_function_sha256=sha(new),
        current_function_ast_sha256=sha(complete_ast(new_node).encode()),
        exact_reversible_substitutions=evidence, complete_original_function_bytes_recovered=True,
        complete_original_function_ast_equal=True, original_case_names=original_case_names(),
        original_case_count=50, original_helpers_reused_without_edit=helpers,
        historical_observer_object_index=99, current_inventory_exact_objects=101,
        original_omission_and_duplication_still_target_observer99=True,
        added_current_tail_inventory_controls=2, added_current_tail_image_controls=4,
        total_expected_rejected_controls=56, original_case_reductions=0,
        native_entries=0, guest_executions=0, runtime_qualified=False)


def check(root=ROOT):
    root = Path(root)
    original, current = (root / ORIGINAL).read_bytes(), (root / CURRENT).read_bytes()
    result = compare(original, current)
    result['source_inputs'] = {name: dict(path=str((root / name).resolve()), bytes=len(raw), sha256=sha(raw))
        for name, raw in ((ORIGINAL, original), (CURRENT, current),
            ('tools/check_disk_init_import_start_runtime_metadata_source.py', Path(__file__).read_bytes()))}
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    report = check()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open('x') as stream:
        stream.write(json.dumps(report, indent=2, sort_keys=True) + '\n')
    print(json.dumps(dict(status=report['status'], original_controls=50,
        additional_controls=6, expected_controls=56, native_entries=0, guest_executions=0)))


if __name__ == '__main__':
    main()
