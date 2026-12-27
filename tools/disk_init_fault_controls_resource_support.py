# SPDX-License-Identifier: GPL-2.0-only
"""Preserve the original layout control catalog on an explicit runtime102 view.

The complete candidate and its original 101-object parent are independently
admitted before this view exists. The view is not a replacement build report.
Neither original verifier nor historical report is modified.
"""
from __future__ import annotations
import contextlib
import copy
import hashlib
import io
import json
from pathlib import Path
import re
import sys
import types

import disk_init_fault_controls_matrix_support as roles
import disk_init_fault_controls_native_support as native
import disk_init_fault_controls_descriptors_support as paths

ROOT = Path(__file__).resolve().parents[1]
ORIGINAL = 'tests/test_disk_init_resource_layout.py'
PIN = '85daf878a7c1f757c5532e3ab4e92389b24cca667b08fa16db3915df6c6236da'
TARGET = 'test-disk-init-resource-layout'
SCHEMA = 'heptakernel.runtime102-resource-layout-campaign.v1'
VIEW_SCHEMA = 'heptakernel.runtime102-resource-layout-observer-view.v1'
OBSERVER_SCHEMA = 'heptakernel.runtime102-resource-layout-controls.v1'
LITERAL_NAMES = ('extra-key-after', 'extra-key-before', 'duplicate-same-value',
    'duplicate-different-value', 'duplicate-escaped-key', 'trailing-comment',
    'trailing-object', 'embedded-newline', 'wrong-key', 'missing-key',
    'boolean-value', 'float-value', 'nested-value', 'array-value', 'null-value')
RECEIPT_NAMES = ('legacy-profile-in-arena', 'old-dma-in-arena',
    'old-setup-source-in-arena', 'mapped-window-is-not-kernel-limit',
    'wrong-predecessor-blob', 'omitted-layout-source')
require, identity, read = roles.require, roles.identity, roles.read_receipt
_selection = None


def canonical(value):
    # JSON equality must distinguish booleans/floats from integer fields.
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False)


def derive(raw):
    require(hashlib.sha256(raw).hexdigest() == PIN, 'Original resource observer changed')
    source = raw.decode('utf-8'); edits = []
    def change(before, after, count=1):
        nonlocal source
        require(source.count(before) == count, 'Ambiguous resource observer derivation')
        source = source.replace(before, after)
        edits.append(dict(before=before, after=after, count=count))
    change('from pathlib import Path', 'from pathlib import Path\nimport disk_init_fault_controls_resource_support as adapter')
    change('ROOT = Path(__file__).resolve().parents[1]', 'ROOT = adapter.original_root()')
    change('original = json.loads(args.runtime_report.read_bytes())',
           'original = adapter.observer_inputs(args.runtime_report)')
    change('runtime.verify_runtime(original)', 'adapter.verify_view(original)')
    change('runtime.verify_runtime(edited)', 'adapter.verify_view(edited)', 2)
    change('(Path(__file__).resolve(), Path(layout.__file__).resolve(), layout.ABI,',
           "(ROOT / 'tests/test_disk_init_resource_layout.py', Path(layout.__file__).resolve(), layout.ABI,")
    change('heptakernel.disk-init-resource-layout-controls.v1', OBSERVER_SCHEMA)
    inverse = source
    for edit in reversed(edits):
        require(inverse.count(edit['after']) == edit['count'], 'Ambiguous resource inverse')
        inverse = inverse.replace(edit['after'], edit['before'])
    require(inverse.encode() == raw, 'Resource derivation lost original source')
    compile(source, '<runtime102-resource-layout>', 'exec')
    return source.encode(), edits


def recipe(root):
    text = (Path(root)/'tools/disk_init_runtime.mk').read_text().replace('\\\n', ' ')
    found = re.findall(r'^' + re.escape(TARGET) + r':([^\n]*)\n((?:\t[^\n]*\n)+)', text, re.M)
    require(len(found) == 1 and found[0][0].split() == ['disk-init-runtime'],
            'Original resource target dependencies changed')
    command = ' '.join(found[0][1].split())
    wanted = '$(disk_init_runtime_consumer) tests/test_disk_init_resource_layout.py --runtime-report "$(disk_init_runtime_report)" --output "$(DISK_INIT_RESOURCE_LAYOUT_TEST_OUTPUT)"'
    require(command == wanted, 'Original complete resource target recipe changed')
    return dict(prerequisites=['disk-init-runtime'], command=command)


def select(report_path):
    global _selection
    require(_selection is None, 'Resource selection is immutable in this process')
    candidate, matrix, built, binding = roles.select(report_path)
    original = candidate.BASELINE_ROOT.resolve()
    raw = (original/ORIGINAL).read_bytes()
    require(raw == (ROOT/ORIGINAL).read_bytes(), 'Original resource source differs')
    derive(raw)
    base = roles.strict_json(read(built['baseline']['report']))
    layout = candidate.runtime.resource_layout
    require(Path(layout.__file__).resolve() == original/'tools/disk_init_resource_layout.py' and
            base['resource_layout'] == layout.binding() and
            base['native']['resource_profile'] == layout.terminal_binding(layout.ARENA_PROFILE),
            'Retained arena resource proof changed')
    view = dict(schema=VIEW_SCHEMA, candidate_image_objects=102,
        preserved_component_graph_objects=101, runtime_qualified=False,
        full_linux_acceptance='HOLD', resource_layout=base['resource_layout'],
        native=dict(resource_profile=base['native']['resource_profile']),
        executable=built['executable'], physical_binding=built['physical_binding'],
        source_inputs=base['source_inputs'])
    selected_recipe = recipe(original)
    workflow = native.workflow_inventory()
    require(selected_recipe == recipe(ROOT) and TARGET in workflow['targets'],
            'Current workflow resource target differs')
    protected = paths.protected_output_roots(binding, view, built['source_inputs'])
    _selection = dict(candidate=candidate, matrix=matrix, built=built, binding=binding,
        original=original, base=base, layout=layout, view=view,
        view_bytes=canonical(view), recipe=selected_recipe, workflow=workflow, protected=protected)
    verify_view(view)
    return _selection


def original_root():
    require(_selection is not None, 'Resource candidate has not been admitted')
    return _selection['original']


def observer_inputs(report_path):
    require(_selection is not None and identity(report_path) == _selection['binding']['runtime_report'],
            'Resource observer attempted another candidate')
    return copy.deepcopy(_selection['view'])


def verify_view(view):
    require(_selection is not None, 'Resource candidate has not been admitted')
    require(type(view) is dict and view.get('schema') == VIEW_SCHEMA,
            'Expected explicit resource observer view')
    layout = _selection['layout']
    require(view['resource_layout'] == layout.binding() and
            view['native']['resource_profile'] == layout.terminal_binding(layout.ARENA_PROFILE),
            'Resource geometry or terminal adaptation differs')
    require(canonical(view) == _selection['view_bytes'],
            'Resource observer view differs from admitted image, source or physical roots')
    return True


def sources(runner):
    selected = _selection
    require(selected is not None, 'Missing resource candidate selection')
    result = roles.source_inputs(selected['candidate'], selected['matrix'], selected['built'], runner)
    for path in (Path(__file__), original_root()/ORIGINAL,
                 Path(selected['layout'].__file__), selected['layout'].ABI,
                 original_root()/'tools/build_disk_init_runtime.py',
                 ROOT/'tools/disk_init_runtime.mk', native.WORKFLOW,
                 ROOT/'tools/disk_init_fault_controls_descriptors_support.py',
                 Path(paths.trace.__file__),
                 ROOT/'tools/disk_init_fault_controls_native_support.py'):
        row = identity(path); result[row['path']] = row
    return dict(sorted(result.items()))


def control_scope(report):
    require(report['schema'] == OBSERVER_SCHEMA and report['status'] == 'PASS' and
        report['full_linux_acceptance'] == 'HOLD' and report['runtime_qualified'] is False and
        all(type(report[k]) is int and report[k] == 0 for k in ('privileged_host_executions','guest_executions')) and
        report['physical_runtime_execution_claimed'] is False and
        report['same_process_positive_readback'] is True and report['all_inputs_and_report_reread'] is True,
        'Resource control scope differs')
    require([r['name'] for r in report['literal_shape_controls']] == list(LITERAL_NAMES) and
        [r['name'] for r in report['controls']] == list(RECEIPT_NAMES) and
        all(r['result'] == 'REJECTED' for r in report['literal_shape_controls'] + report['controls']),
        'Original resource refusal catalog is incomplete or repeated')


def execute(destination, generated_path):
    require(_selection is not None, 'Resource candidate has not been admitted')
    original = original_root()/ORIGINAL
    code, edits = derive(original.read_bytes())
    require(Path(generated_path).read_bytes() == code, 'Derived resource observer changed')
    module = types.ModuleType('_runtime102_resource_layout_observer')
    module.__file__ = str(Path(generated_path).resolve())
    exec(compile(code, module.__file__, 'exec'), module.__dict__)
    require(module.runtime is _selection['candidate'].runtime and module.layout is _selection['layout'],
            'Original resource modules changed source role')
    capture = io.StringIO(); prior = list(sys.argv)
    try:
        sys.argv = [module.__file__, '--runtime-report', _selection['binding']['runtime_report']['path'],
                    '--output', str(Path(destination).resolve())]
        with contextlib.redirect_stdout(capture):
            module.main()
    finally:
        sys.argv = prior
    report = roles.strict_json((Path(destination)/'report.json').read_bytes())
    control_scope(report)
    require(report['runtime_report'] == _selection['binding']['runtime_report'] and
            report['runtime_image'] == _selection['built']['executable']['image'],
            'Resource observer image attribution changed')
    return dict(original_source=identity(original), generated_source=identity(generated_path),
        inverse_edits=edits, report=identity(Path(destination)/'report.json'),
        stdout=capture.getvalue(), literal_refusals=15, receipt_refusals=6,
        actual_candidate_image_objects=102, original_control_bodies_preserved=True)


def normalize(value, old, new):
    if type(value) is str:
        return new + value[len(old):] if value == old or value.startswith(old+'/') else value
    if type(value) is list:
        return [normalize(v,old,new) for v in value]
    if type(value) is dict:
        return {k:normalize(v,old,new) for k,v in value.items()}
    return value


def compare_replay(saved, fresh):
    saved, fresh = Path(saved), Path(fresh)
    left, right = native.census(saved), native.census(fresh)
    require(set(left) == set(right), 'Resource replay artifact inventory differs')
    for name in sorted(left):
        a, b = read(left[name]), read(right[name])
        if name == 'report.json':
            b = normalize(roles.strict_json(b), str(fresh), str(saved))
            require(canonical(roles.strict_json(a)) == canonical(b), 'Resource replay result differs')
        else:
            require(a == b, 'Resource replay complete source snapshot differs: '+name)
    return dict(status='PASS', compared_files=len(left), repeated_literal_refusals=15,
        repeated_receipt_refusals=6, new_native_calls=0, new_guest_executions=0)
