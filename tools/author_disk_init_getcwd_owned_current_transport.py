#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Derive the three bridge-sensitive transport bindings from the fixed builder."""
from __future__ import annotations

import argparse
import ast
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ORIGINAL = ROOT / 'tools/build_disk_init_runtime.py'
ORIGINAL_COMMIT = '4b40312efd58f929966d4296e5b6e0373e50406c'
ORIGINAL_BYTES = 206443
ORIGINAL_SHA256 = 'd4ad3ba41ba2305c1ad2a23d76413ba31a9a69d48ceddc38ed6439c06aae953e'
TARGET = ROOT / 'tools/disk_init_getcwd_owned_current_transport_bindings.py'
CHECKER = ROOT / 'tools/check_disk_init_getcwd_owned_current_transport.py'
TEST = ROOT / 'tests/test_disk_init_getcwd_owned_current_transport.py'
EXPORT = 'native_disk_init_getcwd_owned_frame'
FUNCTIONS = ('call_binding', 'callback_observe_binding', 'anonymous_binding')
BRIDGE = "native.EXPORTS['bridge']"
SCHEMA = 'heptakernel.disk-init-getcwd-owned-current-transport-source.v1'


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def receipt(path, raw):
    return dict(path=str(Path(path).resolve()), bytes=len(raw), sha256=sha(raw))


def original_tree(raw):
    require(len(raw) == ORIGINAL_BYTES and sha(raw) == ORIGINAL_SHA256,
            'Complete original runtime builder differs')
    return ast.parse(raw), raw.decode('utf-8')


def binding_plan(raw):
    """Extract every three-argument image binding asserted by verify_runtime."""
    tree, _ = original_tree(raw)
    verifier = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == 'verify_runtime']
    require(len(verifier) == 1, 'Original runtime verifier is not unique')
    rows = []
    for node in verifier[0].body:
        if not isinstance(node, ast.Assert) or not isinstance(node.test, ast.Compare):
            continue
        left = node.test.left
        if not isinstance(left, ast.Call) or not isinstance(left.func, ast.Name) or len(left.args) != 3:
            continue
        if [ast.dump(arg) for arg in left.args[:2]] != [ast.dump(ast.Name(id=n, ctx=ast.Load())) for n in ('linked', 'image')]:
            continue
        require(len(node.test.ops) == 1 and isinstance(node.test.ops[0], ast.Eq),
                'Original transport comparison differs')
        expected_symbol = ast.parse("report['physical_binding']['symbols']", mode='eval').body
        require(ast.dump(left.args[2]) == ast.dump(expected_symbol), 'Original symbol source differs')
        right = node.test.comparators[0]
        require(isinstance(right, ast.Subscript) and isinstance(right.value, ast.Name) and
                right.value.id == 'report' and isinstance(right.slice, ast.Constant) and
                type(right.slice.value) is str, 'Original transport report field differs')
        rows.append((right.slice.value, left.func.id))
    require(len(rows) == len(set(rows)) == 29 and len({r[0] for r in rows}) == 29,
            'Complete original transport inventory differs')
    require(set(FUNCTIONS) <= {r[1] for r in rows}, 'Bridge-sensitive binding is missing')
    return tuple(rows)


def rendered(raw):
    tree, text = original_tree(raw)
    extracted = {}
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name in FUNCTIONS:
            require(node.name not in extracted, 'Original function is not unique')
            extracted[node.name] = ast.get_source_segment(text, node)
    require(set(extracted) == set(FUNCTIONS), 'Original transport function is missing')
    require(extracted['call_binding'].count(BRIDGE) == 0, 'Call binding no longer uses its explicit call map')
    for name in FUNCTIONS[1:]:
        require(extracted[name].count(BRIDGE) == 1, 'Original bridge label is not unique: ' + name)
    body = []
    for name in FUNCTIONS:
        old = extracted[name]
        new = old.replace(BRIDGE, 'OWNED_EXPORT')
        require(new.replace('OWNED_EXPORT', BRIDGE) == old, 'Complete transport inverse differs')
        body.append(new)
    header = '''#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Generated exact transport functions; see the independent source author."""
from pathlib import Path
import struct
import build_disk_init_runtime as original

native, elf, sha, identity = original.native, original.elf, original.sha, original.identity
anon_start_binding = original.anon_start_binding
OWNED_EXPORT = 'native_disk_init_getcwd_owned_frame'
CALLS = dict(original.CALLS)
CALLS['bridge'] = OWNED_EXPORT
'''
    return (header + 'BINDING_PLAN = ' + repr(binding_plan(raw)) + '\n\n\n' +
            '\n\n\n'.join(body) + '\n').encode('utf-8')


def source_paths():
    return {ORIGINAL, TARGET, CHECKER, TEST, Path(__file__).resolve()}


def check():
    raw = ORIGINAL.read_bytes()
    expected = rendered(raw)
    actual = TARGET.read_bytes()
    require(actual == expected, 'Derived current transport bindings differ')
    require(ORIGINAL.read_bytes() == raw, 'Original builder changed during derivation')
    return dict(schema=SCHEMA, status='PASS', original_commit=ORIGINAL_COMMIT,
        original=receipt(ORIGINAL, raw), target=receipt(TARGET, actual),
        derived_functions=list(FUNCTIONS), complete_function_inverse=True,
        changed_report_bridge_labels=2, call_map_bridge_replacements=1,
        original_binding_count=len(binding_plan(raw)), original_globals_mutated=False,
        compiler_invocations=0, guest_executions=0)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--write', action='store_true', help='Write only the deterministic derived module')
    args = parser.parse_args(argv)
    if args.write:
        TARGET.write_bytes(rendered(ORIGINAL.read_bytes()))
    print(json.dumps(check(), sort_keys=True))


if __name__ == '__main__':
    main()
