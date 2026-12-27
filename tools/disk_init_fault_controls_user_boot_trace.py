# SPDX-License-Identifier: GPL-2.0-only
"""Complete original paging/context catalog replay over retained payload bytes.

Saved allocation ranges describe geometry. They do not record guard bytes or,
when extents have equal sizes, a unique ordering of native argument addresses.
This reader never dereferences a retained address or executes a native owner.
"""
from __future__ import annotations
import ast
import gzip
import hashlib
import json
from pathlib import Path
import random
import struct
import textwrap
import types

import disk_init_fault_controls_matrix_support as roles

require = roles.require
ORIGINALS = {
    'paging': ('tests/test_disk_init_user_paging.py', 'd86c518fa5f6ebf942a1aeaa6e11ef925b9076fcc62c461ec90f5f7d8cb81eac'),
    'context': ('tests/test_disk_init_user_context.py', 'fa2d5c62818a5c7d746c893da3527a8daf8f1199dfb1ea7d2bb52a00a85062bc'),
}
SEEDS = {'paging': 0x4849415041474531, 'context': 0x484941434f4e5445}


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def same(left, right):
    return json.dumps(left, sort_keys=True, separators=(',', ':'), allow_nan=False) == \
        json.dumps(right, sort_keys=True, separators=(',', ':'), allow_nan=False)


def original_tree(kind, raw):
    require(kind in ORIGINALS and sha(raw) == ORIGINALS[kind][1], 'Original user-boot source identity differs')
    return raw.decode(), ast.parse(raw)


def sources(kind, raw):
    text, tree = original_tree(kind, raw)
    main = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == 'main')
    functions = {n.name: ast.get_source_segment(text, n) for n in tree.body
                 if isinstance(n, ast.FunctionDef) and n.name != 'main'}
    streams = [n for n in ast.walk(main) if isinstance(n, ast.With) and len(n.items) == 1 and
        isinstance(n.items[0].context_expr, ast.Call) and isinstance(n.items[0].context_expr.func, ast.Attribute) and
        isinstance(n.items[0].context_expr.func.value, ast.Name) and n.items[0].context_expr.func.value.id == 'gzip' and
        n.items[0].context_expr.func.attr == 'open' and len(n.items[0].context_expr.args) > 1 and
        isinstance(n.items[0].context_expr.args[1], ast.Constant) and n.items[0].context_expr.args[1].value == 'wt']
    require(len(streams) == 1 and isinstance(streams[0].body[0], ast.FunctionDef),
            'Original writing trace loop is missing or ambiguous')
    body = streams[0].body
    inner = body[0]
    expected_name = 'execute' if kind == 'paging' else 'check'
    require(inner.name == expected_name, 'Original complete case observer differs')
    lines = text.splitlines(keepends=True)
    fragment = ''.join(lines[body[0].lineno - 1:body[-1].end_lineno])
    loop = 'def replay_original_body(function, trace, report, rng):\n' + textwrap.indent(textwrap.dedent(fragment), '    ')
    require(ast.dump(ast.Module(body=ast.parse(loop).body[0].body, type_ignores=[]), include_attributes=False) ==
            ast.dump(ast.Module(body=body, type_ignores=[]), include_attributes=False), 'Complete original trace loop changed')
    inner_source = ast.get_source_segment(text, inner)
    factory = 'def original_call(function, trace, report):\n' + textwrap.indent(inner_source, '    ') + \
        '\n    return ' + expected_name + '\n'
    require(ast.dump(ast.parse(factory).body[0].body[0], include_attributes=False) ==
            ast.dump(inner, include_attributes=False), 'Original single-call observer changed')
    catalog_fragment = ''.join(lines[body[1].lineno - 1:body[-1].end_lineno])
    catalog = 'def original_catalog(' + expected_name + ', rng):\n' + textwrap.indent(textwrap.dedent(catalog_fragment), '    ')
    require(ast.dump(ast.Module(body=ast.parse(catalog).body[0].body, type_ignores=[]), include_attributes=False) ==
            ast.dump(ast.Module(body=body[1:], type_ignores=[]), include_attributes=False), 'Original ordered catalog changed')
    seed_nodes = [n for n in ast.walk(main) if isinstance(n, ast.Assign) and
        len(n.targets) == 1 and isinstance(n.targets[0], ast.Name) and n.targets[0].id == 'rng']
    require(len(seed_nodes) == 1 and ast.unparse(seed_nodes[0].value) == 'random.Random(' + str(SEEDS[kind]) + ')',
            'Original deterministic seed changed')
    generated = ('\n\n'.join(functions.values()) + '\n\n' + loop + '\n' + factory + '\n' + catalog).encode()
    compile(generated, '<user-boot-original-replay>', 'exec')
    contract = dict(original_bytes=len(raw), original_sha256=sha(raw), seed=SEEDS[kind],
        unchanged_functions={name: dict(bytes=len(value.encode()), sha256=sha(value.encode())) for name, value in functions.items()},
        original_trace_fragment=dict(bytes=len(fragment.encode()), sha256=sha(fragment.encode())),
        original_call_observer=dict(bytes=len(inner_source.encode()), sha256=sha(inner_source.encode())),
        generated=dict(bytes=len(generated), sha256=sha(generated)), complete_trace_loop_ast_preserved=True,
        complete_case_observer_ast_preserved=True, complete_ordered_catalog_ast_preserved=True,
        original_module_globals_changed=False, native_functions_executed=False)
    return generated, contract


class Extent:
    """Only the original allocation length; no invented observed guard bytes."""
    def __init__(self, length):
        self.length = length

    def __len__(self):
        return self.length


class Payload:
    def __init__(self, raw, allocation):
        self.data = bytes(raw)
        self.length = len(raw)
        self.owner = types.SimpleNamespace(address=allocation)
        self.pointer = allocation + 32
        self.before = Extent(len(raw) + 64)

    def observed(self):
        return self.data


class SavedCalls:
    def __init__(self, kind, rows):
        require(kind in ORIGINALS, 'Unknown user-boot cohort')
        self.kind, self.rows = kind, iter(rows)
        self.current = self.provisional = None
        self.pending, self.used = [], set()
        self.consumed = self.emitted = self.payload_bytes = 0

    def peek(self):
        require(self.provisional is None, 'Previous native observation is incomplete')
        if self.current is None:
            try:
                self.current = next(self.rows)
            except StopIteration:
                raise ValueError('Original user-boot trace is truncated') from None
        require(type(self.current) is dict, 'Invalid original trace record')
        return self.current

    def buffer(self, raw, index=None):
        row = self.peek()
        require(type(raw) is bytes and (index is None or type(index) is int), 'Replay buffer input differs')
        ranges = row['allocation_ranges']
        require(type(ranges) is list and len(ranges) == 3 and
                all(type(pair) is list and len(pair) == 2 and all(type(value) is int for value in pair) and
                    0 < pair[0] < pair[1] <= 1 << 64 for pair in ranges), 'Saved allocation geometry differs')
        require(ranges == sorted(ranges) and all(a[1] <= b[0] for a, b in zip(ranges, ranges[1:])),
                'Saved guarded allocations overlap or are reordered')
        choices = [tuple(pair) for pair in ranges if pair[1] - pair[0] == len(raw) + 64 and tuple(pair) not in self.used]
        require(bool(choices) and len(self.pending) < 3, 'Saved allocation does not fit the original root extent')
        selected = choices[0]
        self.used.add(selected)
        buffer = Payload(raw, selected[0])
        self.pending.append(buffer)
        return buffer

    def function(self, *arguments):
        row = self.peek()
        require(len(arguments) == 6 and all(type(value) is int for value in arguments) and
                len(self.pending) == 3 and len(self.used) == 3, 'Original native argument geometry differs')
        lengths_key = 'root_lengths' if self.kind == 'paging' else 'lengths'
        require(type(row['status']) is int and 0 <= row['status'] < 1 << 32 and
                type(row[lengths_key]) is list and len(row[lengths_key]) == 3 and
                all(type(value) is int and 0 <= value < 1 << 64 for value in row[lengths_key]),
                'Native return word or declared root lengths differ')
        require(list(arguments[::2]) == [buffer.pointer for buffer in self.pending] and
                list(arguments[1::2]) == row[lengths_key] and
                [buffer.data.hex() for buffer in self.pending] == row['before_hex'],
                'Complete original root preimages or declared lengths differ')
        require(type(row['after_hex']) is list and len(row['after_hex']) == 3 and
                all(type(value) is str for value in row['after_hex']), 'Complete postimage inventory differs')
        after = [bytes.fromhex(value) for value in row['after_hex']]
        require([len(value) for value in after] == [buffer.length for buffer in self.pending],
                'Complete postimage extents differ')
        for buffer, value in zip(self.pending, after, strict=True):
            buffer.data = value
        self.payload_bytes += sum(map(len, after))
        self.pending, self.used = [], set()
        self.provisional, self.current = row, None
        self.consumed += 1
        return row['status']

    def write(self, line):
        require(type(line) is str and line.endswith('\n') and len(line.splitlines()) == 1 and
                self.provisional is not None and self.consumed == self.emitted + 1 and
                same(roles.strict_json(line), self.provisional), 'Complete original trace observation differs')
        self.provisional = None
        self.emitted += 1
        return len(line)

    def finish(self):
        require(self.current is self.provisional is None and not self.pending and not self.used and
                self.consumed == self.emitted, 'Incomplete original user-boot observation')
        try:
            next(self.rows)
        except StopIteration:
            return
        raise ValueError('Extra or repeated original user-boot record')


def copied(kind, observer, session):
    generated, contract = sources(kind, Path(observer.__file__).read_bytes())
    result = types.ModuleType('_user_boot_original_replay_' + kind)
    result.__dict__.update({name: value for name, value in vars(observer).items()
                           if not name.startswith('__') and name not in ('C', 'Buffer')})
    result.Buffer = session.buffer
    result.C = types.SimpleNamespace(addressof=lambda owner: owner.address)
    exec(compile(generated, '<user-boot-original-replay>', 'exec'), result.__dict__)
    return result, generated, contract


def records(stream):
    for line in stream:
        require(line.endswith(b'\n'), 'Truncated original trace line')
        yield roles.strict_json(line)


def empty_report():
    return dict(cases=[], native_calls=0, accepted_calls=0, refusal_calls=0, complete_root_bytes_compared=0)


def readback(kind, observer, report, directory):
    path = Path(directory) / 'calls.jsonl.gz'
    before = roles.identity(path)
    if kind == 'paging':
        require(report['trace'] == before and report['random_seed'] == SEEDS[kind],
                'Original paging stream identity or seed differs')
    else:
        require('trace' not in report, 'Original context report trace schema differs')
    with gzip.open(path, 'rb') as stream:
        session = SavedCalls(kind, records(stream))
        observer_copy, generated, contract = copied(kind, observer, session)
        expected = empty_report()
        observer_copy.replay_original_body(session.function, session, expected, random.Random(SEEDS[kind]))
        session.finish()
    require(all(same(report.get(name), value) for name, value in expected.items()),
            'Complete original case catalog or measurements differ')
    require(session.consumed == report['native_calls'] and session.payload_bytes == report['complete_root_bytes_compared'] and
            roles.identity(path) == before, 'Original trace census, payload totals or bytes changed')
    if kind == 'paging':
        require(report['accepted_calls'] == 108 and same(report['observer_controls'], observer_copy.observer_controls()),
                'Original paging acceptance total or complete observer controls changed')
    return dict(status='PASS', trace=before, source_oracle=contract,
        complete_ordered_original_catalog_replayed=True, complete_saved_records_replayed=session.consumed,
        complete_root_payload_bytes_replayed=session.payload_bytes, original_module_globals_changed=False,
        saved_allocation_ranges_replayed=True, exact_native_argument_address_order_saved=False,
        original_live_guard_checks_preserved=True, saved_canary_bytes=0, saved_guard_checks_replayed=False,
        new_native_calls=0, new_hia_compiler_executions=0, new_guest_executions=0)


def context_catalogs(observer):
    """Read the pinned original protected/compiled-control expressions exactly."""
    raw = Path(observer.__file__).read_bytes()
    text, tree = original_tree('context', raw)
    protected = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == 'protected_cases')
    catalog = next(n for n in protected.body if isinstance(n, ast.Assign) and
        any(isinstance(target, ast.Name) and target.id == 'cases' for target in n.targets))
    dirty = [n for n in protected.body if isinstance(n, ast.Assign) and any(
        isinstance(target, ast.Name) and target.id == 'dirty' or
        isinstance(target, ast.Subscript) and isinstance(target.value, ast.Name) and target.value.id == 'dirty'
        for target in n.targets)]
    require(len(dirty) == 2, 'Original protected-case dirty fixture changed')
    environment = dict(vars(observer))
    exec(compile(ast.Module(body=dirty, type_ignores=[]), '<original-protected-fixture>', 'exec'), environment)
    protection = eval(compile(ast.Expression(catalog.value), '<original-protected-catalog>', 'eval'), environment)
    main = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == 'main')
    compiled = [n for n in ast.walk(main) if isinstance(n, ast.For) and isinstance(n.target, ast.Tuple) and
        [x.id for x in n.target.elts if isinstance(x, ast.Name)] == ['name', 'old', 'new', 'policy', 'records']]
    require(len(compiled) == 1, 'Original compiled-control catalog is ambiguous')
    controls = eval(compile(ast.Expression(compiled[0].iter), '<original-context-control-catalog>', 'eval'), environment)
    require(len(protection) == 7 and len(controls) == 6, 'Original protected or compiled-control count differs')
    return protection, controls


def protected_readback(observer, report):
    protection, _ = context_catalogs(observer)
    expected = []
    for label, policy, startup, context in protection:
        wanted = observer.expected(policy, startup, context)
        expected.append(dict(label=label, status=wanted[0], exit_status=0,
            before_hex=[value.hex() for value in (policy, startup, context)],
            after_hex=[value.hex() for value in wanted[1:]], exact_root_end_guard_pages=True))
    require(same(report['protected_cases'], expected) and type(report['protected_native_calls']) is int and
            report['protected_native_calls'] == 7, 'Complete original protected child catalog differs')
    return dict(original_native_child_calls=7, complete_original_catalog_and_exit_statuses_bound=True,
        parent_expected_payload_records_reconstructed=True, raw_child_postimages_saved=False,
        guard_page_mechanism_rerun=False, new_native_calls=0)


def context_mutation_result(observer, name, policy, records):
    """Independent byte effects of the six explicitly changed original stores/guards."""
    _, _, _, callback, _, top, _, _, irq_callback, irq_state = struct.unpack('<10Q', policy)
    entry = struct.unpack_from('<Q', records)[0]
    output = bytearray(observer.words(callback, top, irq_callback, irq_state) + bytes(120) +
                       observer.words(entry, 0x43, 0x202, 0x40002f40, 0x3b))
    if name == 'wrong-user-cs':
        struct.pack_into('<Q', output, 160, 35)
    elif name == 'wrong-irq-callback':
        struct.pack_into('<Q', output, 16, irq_state)
    elif name == 'old-frame-offset':
        struct.pack_into('<Q', output, 152, 0)
        struct.pack_into('<Q', output, 136, entry)
    else:
        require(name in ('skip-startup-binding', 'skip-irq-context-disjointness', 'skip-irq-state-extent'),
                'Unknown context control effect')
    return 0, bytes(output)
