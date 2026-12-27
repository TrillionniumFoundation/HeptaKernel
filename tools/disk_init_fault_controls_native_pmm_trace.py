#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Replay complete native PMM/claim observations with the original observer bodies.

This executes no native function. A byte-buffer transport supplies retained
postimages to isolated copies of the original observer functions. Their
models, loops and assertions remain unchanged. Original module globals are
never modified. Canary bytes and some immutable lifetime postimages were not
saved by the original mains and receive no additional replay observation credit.
"""
from __future__ import annotations

import ast
import gzip
import hashlib
import json
from pathlib import Path
import textwrap
import types

import disk_init_fault_controls_matrix_support as roles

require = roles.require
MASK = (1 << 64) - 1
ORIGINALS = {
    'pmm': ('tests/test_disk_init_pmm.py', '8b4bc7be3324ffedf81b83c8a65fc0b0f293a5c75d7c4a67843d306211c52843'),
    'claim': ('tests/test_disk_init_user_memory_claim.py', '5e0d9df2558b05113de1fbfc17fc0ae83ee5c7207b5c8e5244b6e5e5de3da2f2'),
}


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def same_json(left, right):
    return json.dumps(left, sort_keys=True, separators=(',', ':'), allow_nan=False) == \
           json.dumps(right, sort_keys=True, separators=(',', ':'), allow_nan=False)


def observer_sources(kind, raw):
    """Extract unchanged observer functions and the complete original trace loop."""
    require(kind in ORIGINALS and sha(raw) == ORIGINALS[kind][1], 'Original PMM observer source identity differs')
    text = raw.decode()
    tree = ast.parse(text)
    main = next(node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == 'main')
    functions = [node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name != 'main']
    pieces = {node.name: ast.get_source_segment(text, node) for node in functions}
    require('lifetime' in pieces and 'trace_row' in pieces, 'Complete original observer functions missing')
    streams = [node for node in ast.walk(main) if isinstance(node, ast.With) and len(node.items) == 1 and
        isinstance(node.items[0].context_expr, ast.Call) and
        isinstance(node.items[0].context_expr.func, ast.Attribute) and
        isinstance(node.items[0].context_expr.func.value, ast.Name) and
        node.items[0].context_expr.func.value.id == 'gzip' and node.items[0].context_expr.func.attr == 'open']
    require(len(streams) == 1, 'Original complete trace-loop boundary differs')
    body = streams[0].body
    lines = text.splitlines(keepends=True)
    original_loop = ''.join(lines[body[0].lineno - 1:body[-1].end_lineno])
    arguments = 'coordinator, pages, trace, report' if kind == 'pmm' else 'native, pool_native, pages, trace, report'
    loop = 'def replay_original_body(' + arguments + '):\n' + textwrap.indent(textwrap.dedent(original_loop), '    ')
    generated_loop = ast.parse(loop).body[0].body
    require(ast.dump(ast.Module(body=generated_loop, type_ignores=[]), include_attributes=False) ==
            ast.dump(ast.Module(body=body, type_ignores=[]), include_attributes=False),
            'Original main trace body changed during extraction')
    try_body = next(node.body for node in main.body if isinstance(node, ast.Try))
    first = 'coordinator_calls' if kind == 'pmm' else 'pool_initializations'
    starts = [index for index, node in enumerate(try_body) if isinstance(node, ast.Assign) and
        any(isinstance(target, ast.Subscript) and isinstance(target.value, ast.Name) and
            target.value.id == 'report' and isinstance(target.slice, ast.Constant) and
            target.slice.value == first for target in node.targets)]
    require(len(starts) == 1, 'Original final measurement boundary differs')
    start = starts[0]
    stop = next(index for index in range(start + 1, len(try_body)) if isinstance(try_body[index], ast.Expr) and
        isinstance(try_body[index].value, ast.Call) and isinstance(try_body[index].value.func, ast.Attribute) and
        isinstance(try_body[index].value.func.value, ast.Name) and try_body[index].value.func.value.id == 'report' and
        try_body[index].value.func.attr == 'update')
    final_body = try_body[start:stop]
    original_totals = ''.join(lines[final_body[0].lineno - 1:final_body[-1].end_lineno])
    totals = 'def replay_original_totals(report):\n' + textwrap.indent(textwrap.dedent(original_totals), '    ')
    require(ast.dump(ast.Module(body=ast.parse(totals).body[0].body, type_ignores=[]), include_attributes=False) ==
            ast.dump(ast.Module(body=final_body, type_ignores=[]), include_attributes=False),
            'Original final measurements changed during extraction')
    generated = ('\n\n'.join(pieces.values()) + '\n\n' + loop + '\n' + totals).encode()
    compile(generated, '<original-pmm-observer-replay>', 'exec')
    contract = dict(original_bytes=len(raw), original_sha256=sha(raw),
        unchanged_functions={name: dict(bytes=len(value.encode()), sha256=sha(value.encode())) for name, value in pieces.items()},
        original_trace_loop=dict(bytes=len(original_loop.encode()), sha256=sha(original_loop.encode())),
        original_totals=dict(bytes=len(original_totals.encode()), sha256=sha(original_totals.encode())),
        replay_source=dict(bytes=len(generated), sha256=sha(generated)),
        complete_original_loop_ast_preserved=True, complete_original_totals_ast_preserved=True,
        original_module_globals_changed=False, native_functions_executed=False,
        original_live_guard_implementation_executed_in_replay=False)
    return generated, contract


class SavedBuffer:
    def __init__(self, raw, address):
        self.data = bytes(raw)
        self.length = len(self.data)
        self.address = address

    def read(self):
        return self.data


class RetainedTrace:
    """Supply recorded output bytes; independent original models judge them."""
    def __init__(self, rows):
        self.rows = iter(rows)
        self.current = None
        self.pending = []
        self.live = {}
        self.provisional = None
        self.consumed = self.emitted = 0
        self.synthetic_address = 0x100000000
        self.counts = {}

    def peek(self):
        require(self.provisional is None, 'Previous native trace was not observed completely')
        if self.current is None:
            try:
                self.current = next(self.rows)
            except StopIteration:
                raise ValueError('Original native trace is truncated') from None
        require(type(self.current) is dict and self.current.get('kind') in ('coordinator', 'pool', 'claim', 'lifetime'),
                'Original native trace kind differs')
        return self.current

    def buffer(self, raw, marker):
        row = self.peek()
        require(type(raw) in (bytes, bytearray) and type(marker) is int, 'Replay buffer input differs')
        index = len(self.pending)
        if row['kind'] != 'lifetime':
            require(type(row.get('addresses')) is list and len(row['addresses']) == 3 and index < 3,
                    'Saved root address inventory differs')
            address = row['addresses'][index]
            require(type(address) is int and 32 <= address and address + len(raw) + 32 <= 1 << 64,
                    'Saved guarded-root address range is invalid')
        else:
            require(index < 2, 'Unexpected saved lifetime temporary buffer')
            while any(not (self.synthetic_address + len(raw) + 32 <= old.address - 32 or
                           old.address + old.length + 32 <= self.synthetic_address - 32)
                      for old in self.live.values()):
                self.synthetic_address += 0x10000
            address = self.synthetic_address
            self.synthetic_address += 0x10000
        buffer = SavedBuffer(raw, address)
        self.pending.append(buffer)
        self.live[address] = buffer
        return buffer

    def function(self, kind):
        def consume(*arguments):
            row = self.peek()
            require(row['kind'] == kind and len(arguments) == 6 and all(type(v) is int for v in arguments),
                    'Saved native call kind or argument geometry differs')
            require(type(row.get('status')) is int and 0 <= row['status'] <= MASK,
                    'Saved native return word is invalid')
            addresses, lengths = arguments[::2], arguments[1::2]
            require(all(address in self.live for address in addresses), 'Replay references an unknown root')
            buffers = [self.live[address] for address in addresses]
            require(len({id(item) for item in buffers}) == 3, 'Replay native roots overlap')
            if kind == 'lifetime':
                require(self.pending == buffers[:2] and len(self.pending) == 2 and
                    lengths[:2] == (32, 24) and lengths[2] == row['exact_state_bytes'] and
                    0 < lengths[2] <= buffers[2].length == 4096 and
                    buffers[0].read().hex() == row['request'] and
                    buffers[2].read().hex() == row['metadata_before'],
                    'Saved lifetime request/state preimage differs')
                if 'state_address' in row:
                    require(type(row['state_address']) is int and row['state_address'] == addresses[2],
                            'Lifetime state moved away from the admitted metadata')
                postimages = [bytes.fromhex(row['reply']), bytes.fromhex(row['metadata_after'])]
                require(list(map(len, postimages)) == [24, 4096], 'Saved lifetime postimage geometry differs')
                buffers[1].data, buffers[2].data = postimages
            else:
                require(self.pending == buffers and len(self.pending) == 3 and
                    list(addresses) == row['addresses'] and
                    list(lengths) == [buffer.length for buffer in buffers] and
                    [buffer.read().hex() for buffer in buffers] == row['before'],
                    'Complete native root preimages or address ordering differ')
                ranges = sorted((buffer.address - 32, buffer.address + buffer.length + 32) for buffer in buffers)
                require(all(left[1] <= right[0] for left, right in zip(ranges, ranges[1:])),
                        'Saved guarded root allocations overlap')
                require(type(row.get('after')) is list and len(row['after']) == 3 and
                        all(type(value) is str for value in row['after']), 'Saved postimage inventory differs')
                postimages = [bytes.fromhex(value) for value in row['after']]
                require(list(map(len, postimages)) == list(lengths), 'Complete root postimage lengths differ')
                for buffer, value in zip(buffers, postimages, strict=True):
                    buffer.data = value
            self.pending = []
            self.provisional = row
            self.current = None
            self.consumed += 1
            self.counts[kind] = self.counts.get(kind, 0) + 1
            return row['status']
        return consume

    def write(self, line):
        require(type(line) is str and line.endswith('\n') and len(line.splitlines()) == 1 and
                self.provisional is not None and self.consumed == self.emitted + 1,
                'Original trace publication boundary differs')
        require(same_json(roles.strict_json(line), self.provisional),
                'Original model, label, request, reply, state or publication trace differs')
        self.provisional = None
        self.emitted += 1
        return len(line)

    def finish(self):
        require(self.current is self.provisional is None and not self.pending and self.consumed == self.emitted,
                'Incomplete original trace observation')
        try:
            next(self.rows)
        except StopIteration:
            return
        raise ValueError('Original native trace has extra or duplicated records')


def copied_observer(kind, observer, session):
    generated, contract = observer_sources(kind, Path(observer.__file__).read_bytes())
    module = types.ModuleType('_original_pmm_saved_observer_' + kind)
    for name in ('MASK', 'PAGE', 'LOW', 'HIGH', 'SEED', 'support', 'reference', 'allocator_model',
                 'pmm_reference', 'struct', 'random', 'json'):
        if hasattr(observer, name):
            module.__dict__[name] = getattr(observer, name)
    module.__dict__['Buffer'] = session.buffer
    exec(compile(generated, '<original-pmm-observer-replay>', 'exec'), module.__dict__)
    return module, generated, contract


def records(stream):
    for line in stream:
        require(line.endswith(b'\n'), 'Truncated original trace line')
        yield roles.strict_json(line)


def readback(kind, observer, report, directory):
    path = Path(directory) / 'trace.jsonl.gz'
    before = roles.identity(path)
    require(report['trace'] == before and report['seed'] == observer.SEED, 'Original trace or fixture seed changed')
    with gzip.open(path, 'rb') as stream:
        session = RetainedTrace(records(stream))
        copied, generated, contract = copied_observer(kind, observer, session)
        expected = dict(cases=[], lifetimes=[])
        if kind == 'pmm':
            copied.replay_original_body(session.function('coordinator'), session.function('lifetime'), session, expected)
        else:
            expected['pools'] = []
            copied.replay_original_body(session.function('claim'), session.function('pool'),
                                        session.function('lifetime'), session, expected)
        session.finish()
        copied.replay_original_totals(expected)
    require(all(same_json(report.get(key), value) for key, value in expected.items()),
            'Complete original case/lifetime summaries or measurements differ')
    require(roles.identity(path) == before, 'Original trace changed during complete replay')
    calls = report['coordinator_calls'] if kind == 'pmm' else report['pool_initializations'] + report['claim_calls']
    require(session.consumed == calls + report['allocator_lifetime_calls'], 'Original native call census differs')
    return dict(status='PASS', original_source_oracle=contract,
        complete_saved_records_replayed=session.consumed, record_kinds=session.counts,
        complete_ordered_catalog_and_lifetimes_replayed=True,
        exact_original_summary_recomputed=True, original_module_globals_changed=False,
        saved_canary_bytes=0, saved_canaries_replayed=False,
        original_live_guard_checks_preserved=True,
        lifetime_request_postimages_saved=False,
        pmm_lifetime_boot_work_postimages_saved=kind != 'pmm',
        partial_work_bytes_compared=report['partial_work_bytes_compared'],
        allowed_refusal_scratch_bytes_not_counted=report['allowed_refusal_scratch_bytes_not_counted'],
        lifetime_reply_bytes_replayed=24 * report['allocator_lifetime_calls'],
        new_native_calls=0, new_hia_compilations=0, new_guest_executions=0)
