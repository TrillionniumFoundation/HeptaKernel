#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Run the preserved startup refusal cohorts against the actual runtime102 ELF.

The observer view is not a runtime build report.  It explicitly combines the
unchanged 101-object component proofs with the separately admitted 102-object
image, physical layout, caller bindings and stack proof.  Neither input report
nor either verifier is modified.  Exact source derivation retains every
original assertion and refusal case except the obsolete top-level admission.
"""
from __future__ import annotations

import contextlib
import hashlib
import io
import json
from pathlib import Path
import re
import sys
import types

import disk_init_fault_controls_matrix_support as roles
import disk_init_fault_controls_native_support as native

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = 'heptakernel.disk-init-fault-controls-startup8.v1'
VIEW_SCHEMA = 'heptakernel.disk-init-fault-controls-startup-observer-view.v1'
PINS = {
    'memory_admit': ('ab0e97b03735b45d970696528f4cd14eea63e9446d925e53836cfdbbddecc842', 32),
    'memory_start': ('3b5f8310579a081b5e17b0029c75a832742276d0ff9475759083005bdb554cff', 7),
    'exec_start': ('fc7413406f13fbddffe568e02c97c0d663698c74707ee293840b3798c0905ca1', 53),
    'stack_start': ('2d9b5f262be146e15843d5b66f28fe68e2cd7841bb029635c7906fb6fcc19d76', 39),
    'context_start': ('5ab82a67362e83ddca2b88067ba5a0ab69c1097a0743b0b5f16875e02735a0b3', 44),
    'pages_start': ('c975a7c53bf7cd1fa68b6f59406695195e5fd59565fa58565333aa7d5dd818a3', 62),
    'anon_start': ('40bd26906e2bd311601b31a291e7687f511bcfcb1ef375c18224a1f560b6b504', 71),
    'paging_start': ('f64583a2230edf1521dfa2937747ac2b02acb4a264214fe587461feb603091e6', 62),
}
KINDS = tuple(PINS)
TARGETS = tuple('test-disk-init-' + k.replace('_', '-') + '-binding' for k in KINDS)
require, identity, read = roles.require, roles.identity, roles.read_receipt
_selection = None


def source_path(kind, root=ROOT):
    require(kind in PINS, 'Unknown startup observer')
    return Path(root) / 'tests' / ('test_disk_init_' + kind + '_runtime_binding.py')


def derive(kind, raw):
    """Closed whole-file transformation; its exact inverse must recover the pin."""
    require(kind in PINS and hashlib.sha256(raw).hexdigest() == PINS[kind][0],
            'Original startup observer source changed: ' + kind)
    source = raw.decode('utf-8')
    edits = []

    def change(old, new):
        nonlocal source
        require(source.count(old) == 1, 'Startup derivation is ambiguous: ' + kind + ': ' + old)
        source = source.replace(old, new, 1)
        edits.append(dict(before=old, after=new))

    change('from pathlib import Path',
           'from pathlib import Path\nimport disk_init_fault_controls_startup_binding_support as adapter')
    change('ROOT=Path(__file__).resolve().parents[1]', 'ROOT=adapter.original_root()')
    if kind == 'memory_start':
        change('runtime=json.loads(report_path.read_bytes())', 'runtime=adapter.observer_inputs(report_path)')
        change("assert runtime['native_linked_object_count']==current['linked_object_count']>=80",
               "assert runtime['native_linked_object_count']==102 and current['linked_object_count']==101")
        change("current_runtime_native_objects=current['linked_object_count']",
               "current_runtime_native_objects=runtime['native_linked_object_count']")
        change('(Path(__file__).resolve(),Path(native.__file__).resolve())',
               "(ROOT/'tests/test_disk_init_memory_start_runtime_binding.py',Path(native.__file__).resolve())")
        change('heptakernel.memory-start-receipt-controls.v1',
               'heptakernel.runtime102-memory-start-receipt-controls.v1')
    else:
        if kind == 'memory_admit':
            change('built=json.loads(args.runtime_report.read_bytes())\n        runtime.verify_runtime(built)',
                   'built=adapter.observer_inputs(args.runtime_report)')
        else:
            change('built=json.loads(args.runtime_report.read_bytes());runtime.verify_runtime(built)',
                   'built=adapter.observer_inputs(args.runtime_report)')
        if "current_runtime_native_object_count=built['native']['linked_object_count']" in source:
            change("current_runtime_native_object_count=built['native']['linked_object_count']",
                   "current_runtime_native_object_count=built['native_linked_object_count']")
        original_schema = re.findall(r'heptakernel\.[a-z-]+-runtime-binding-test\.v1', source)
        require(len(original_schema) == 1, 'Original startup schema missing')
        change(original_schema[0], original_schema[0].replace('heptakernel.', 'heptakernel.runtime102-'))
    restored = source
    for edit in reversed(edits):
        require(restored.count(edit['after']) == 1, 'Startup derivation inverse is ambiguous')
        restored = restored.replace(edit['after'], edit['before'], 1)
    require(restored.encode() == raw, 'Startup derivation does not preserve the complete original')
    compile(source, '<runtime102-startup-' + kind + '>', 'exec')
    return source.encode(), edits


def select(report_path):
    global _selection
    require(_selection is None, 'Startup selection is immutable in this process')
    candidate, matrix, built, binding = roles.select(report_path)
    base = roles.strict_json(read(built['baseline']['report']))
    original = candidate.BASELINE_ROOT.resolve()
    for kind in KINDS:
        path = source_path(kind, original)
        require(path.read_bytes() == source_path(kind).read_bytes(),
                'Original startup observer differs from this checkout')
        derive(kind, path.read_bytes())
    bindings = built['physical_transport']['complete_physical_and_transport_bindings']
    view = dict(schema=VIEW_SCHEMA, status='BUILT', runtime_qualified=False,
        native=base['native'], native_linked_object_count=102,
        executable=built['executable'], physical_binding=built['physical_binding'],
        boot_stack_proof=built['stack_proofs']['boot'],
        source_inputs=base['source_inputs'], output=base['output'])
    for key, value in bindings.items():
        view['native_' + key + '_binding'] = value
    require(view['native']['linked_object_count'] == 101 and
            view['native']['object_sha256'] == base['native']['object_sha256'] and
            built['executable']['executable_binding']['native_objects'] == 102,
            'Preserved component graph and actual image graph were conflated')
    make = (ROOT/'tools/disk_init_runtime.mk').read_text().replace('\\\n', ' ')
    recipes = {}
    for kind, target in zip(KINDS, TARGETS, strict=True):
        matches = re.findall(r'^' + re.escape(target) + r':[^\n]*\n((?:\t[^\n]*\n)+)', make, re.M)
        require(len(matches) == 1 and str(source_path(kind).relative_to(ROOT)) in matches[0],
                'Startup target no longer invokes its original observer')
        recipes[target] = matches[0]
    _selection = dict(candidate=candidate, matrix=matrix, built=built, base=base,
                      original=original, binding=binding, view=view, recipes=recipes)
    return _selection


def original_root():
    require(_selection is not None, 'Startup image has not been admitted')
    return _selection['original']


def observer_inputs(report_path):
    require(_selection is not None and identity(report_path) == _selection['binding']['runtime_report'],
            'Startup observer attempted to select another image')
    # The observer receives no purported original runtime schema. Its component
    # proofs retain their 101-object identity; actual ELF/transport/stack is 102.
    require(_selection['view']['schema'] == VIEW_SCHEMA, 'Startup observer view changed')
    return _selection['view']


def sources(runner):
    require(_selection is not None, 'Missing startup selection')
    result = roles.source_inputs(_selection['candidate'], _selection['matrix'],
                                _selection['built'], runner)
    for kind in KINDS:
        path = source_path(kind, original_root())
        result[str(path)] = identity(path)
    for path in (Path(__file__).resolve(), ROOT/'tools/disk_init_runtime.mk',
                 ROOT/'tools/disk_init_fault_controls_startup_bindings.mk'):
        result[str(path)] = identity(path)
    return dict(sorted(result.items()))


def execute(kind, destination, generated_path):
    require(_selection is not None, 'Missing startup selection')
    original = source_path(kind, original_root())
    expected, edits = derive(kind, original.read_bytes())
    require(Path(generated_path).read_bytes() == expected, 'Derived startup observer changed')
    module = types.ModuleType('_runtime102_startup_' + kind)
    module.__file__ = str(Path(generated_path).resolve())
    exec(compile(expected, module.__file__, 'exec'), module.__dict__)
    if kind == 'memory_start':
        require(Path(module.native.__file__).resolve().is_relative_to(original_root()),
                'Memory-start provider loaded outside its original tree')
    else:
        require(module.runtime is _selection['candidate'].runtime and module.ROOT == original_root(),
                'Startup observer rebound the original verifier')
    argv = list(sys.argv)
    capture = io.StringIO()
    try:
        sys.argv = [module.__file__, '--runtime-report', _selection['binding']['runtime_report']['path'],
                    '--output', str(Path(destination).resolve())]
        with contextlib.redirect_stdout(capture):
            module.main()
    finally:
        sys.argv = argv
    report_path = Path(destination)/'report.json'
    report = roles.strict_json(report_path.read_bytes())
    require(report['status'] == 'PASS' and report['rejected_controls'] == PINS[kind][1] and
            len(report['controls']) == len({x['name'] for x in report['controls']}) == PINS[kind][1],
            'Original startup refusal catalog was not completed')
    require(all(x.get('status') == 'REJECT' or x.get('rejected') is True for x in report['controls']),
            'Startup refusal outcome differs')
    require(not report.get('runtime_qualified', False) and
            all(report.get(k, 0) == 0 for k in ('native_executions', 'qemu_boots',
                'new_native_executions', 'new_guest_executions')), 'Static startup cohort acquired execution credit')
    return dict(kind=kind, target=TARGETS[KINDS.index(kind)], original_source=identity(original),
        generated_source=identity(generated_path), inverse_edits=edits,
        report=identity(report_path), rejected_controls=report['rejected_controls'],
        stdout=capture.getvalue(), original_control_bodies_preserved=True,
        actual_candidate_image_objects=102, preserved_component_graph_objects=101)


def normalized_json(raw, old_root, new_root):
    """Normalize only a fresh replay directory in structured retained output."""
    value = roles.strict_json(raw)
    old_root, new_root = str(old_root), str(new_root)
    def visit(item):
        if isinstance(item, str):
            return new_root + item[len(old_root):] if item == old_root or item.startswith(old_root + '/') else item
        if isinstance(item, list):
            return [visit(x) for x in item]
        if isinstance(item, dict):
            return {key: visit(x) for key, x in item.items()}
        return item
    return visit(value)


def compare_replay(saved_root, replay_root):
    """Compare every regenerated mutation, then the complete observer report."""
    saved_root, replay_root = Path(saved_root), Path(replay_root)
    saved = native.census(saved_root)
    replay = native.census(replay_root)
    require(set(saved) == set(replay), 'Startup replay artifact inventory differs')
    mapped = {}
    for name in sorted(set(saved) - {'report.json'}):
        a, b = read(saved[name]), read(replay[name])
        if name.endswith('.json'):
            require(roles.strict_json(a) == normalized_json(b, replay_root, saved_root),
                    'Startup replay structured mutation differs: ' + name)
        else:
            require(a == b, 'Startup replay complete mutation bytes differ: ' + name)
        mapped[replay[name]['path']] = saved[name]
    expected = roles.strict_json(read(saved['report.json']))
    actual = normalized_json(read(replay['report.json']), replay_root, saved_root)
    # The receipt-mutant JSON contains its own output directory. Once its full
    # normalized contents match, bind its original receipt in the comparison.
    if 'malformed_receipt_copy' in actual:
        fresh = roles.strict_json(read(replay['report.json']))['malformed_receipt_copy']
        require(fresh['path'] in mapped and fresh == identity(fresh['path']),
                'Startup replay receipt mutant is not a compared artifact')
        actual['malformed_receipt_copy'] = mapped[fresh['path']]
    require(actual == expected, 'Startup replay complete observer result differs')
    return dict(status='PASS', compared_files=len(saved),
                complete_mutations_compared=len(saved)-1, new_native_executions=0, new_guest_executions=0)
