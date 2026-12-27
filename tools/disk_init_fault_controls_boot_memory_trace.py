# SPDX-License-Identifier: GPL-2.0-only
"""Replay complete original boot-memory catalogs and recorded guarded roots.

Retained addresses are never dereferenced. The saved loader-string nonce is
a fixture input. Original success scratch and partial-refusal scopes remain.
"""
from __future__ import annotations
import ast
import gzip
import hashlib
import json
from pathlib import Path
import re
import struct
import textwrap
import types

import disk_init_fault_controls_matrix_support as roles

require = roles.require
ORIGINAL = ('tests/test_disk_boot_memory.py',
            'b72fb54304713233d27af44c9a31b3c11140e67b131540f1ad2eb500d5cc1792')


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def same(left, right):
    return json.dumps(left, sort_keys=True, separators=(',', ':'), allow_nan=False) == \
        json.dumps(right, sort_keys=True, separators=(',', ':'), allow_nan=False)


def sources(raw):
    require(sha(raw) == ORIGINAL[1], 'Original boot-memory source identity differs')
    text, tree = raw.decode(), ast.parse(raw)
    nodes = [node for node in tree.body if isinstance(node, (ast.FunctionDef, ast.ClassDef)) and node.name != 'main']
    main = next(node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == 'main')
    streams = [node for node in ast.walk(main) if isinstance(node, ast.With) and len(node.items) == 1 and
        isinstance(node.items[0].context_expr, ast.Call) and
        ast.unparse(node.items[0].context_expr.func) == 'gzip.open' and
        len(node.items[0].context_expr.args) > 1 and
        ast.literal_eval(node.items[0].context_expr.args[1]) == 'wt']
    require(len(streams) == 1 and len(streams[0].body) == 1 and isinstance(streams[0].body[0], ast.For),
            'Original complete boot-memory trace catalog differs')
    body = streams[0].body
    lines = text.splitlines(keepends=True)
    fragment = ''.join(lines[body[0].lineno - 1:body[-1].end_lineno])
    loop = 'def replay_original_body(fn, trace, report):\n' + textwrap.indent(textwrap.dedent(fragment), '    ')
    require(ast.dump(ast.Module(body=ast.parse(loop).body[0].body, type_ignores=[]), include_attributes=False) ==
        ast.dump(ast.Module(body=body, type_ignores=[]), include_attributes=False), 'Original trace-loop AST differs')
    pieces = {node.name: ast.get_source_segment(text, node) for node in nodes}
    generated = ('\n\n'.join(pieces.values()) + '\n\n' + loop).encode()
    compile(generated, '<original-boot-memory-readback>', 'exec')
    contract = dict(original_bytes=len(raw), original_sha256=sha(raw),
        unchanged_functions_and_classes={name: dict(bytes=len(value.encode()), sha256=sha(value.encode()))
                                        for name, value in pieces.items()},
        complete_original_trace_loop=dict(bytes=len(fragment.encode()), sha256=sha(fragment.encode())),
        generated=dict(bytes=len(generated), sha256=sha(generated)),
        complete_ordered_catalog_and_receipt_reuse_ast_preserved=True,
        complete_original_invoke_and_reference_preserved=True, original_module_globals_changed=False)
    return generated, contract


class RecordedNonce:
    def __init__(self, value):
        require(type(value) is str and re.fullmatch('[0-9a-f]{32}', value) is not None,
                'Saved optional loader-string nonce differs')
        self.value, self.calls = value, 0

    def token_hex(self, count):
        require(type(count) is int and count == 16 and self.calls == 0,
                'Original random fixture input count or extent differs')
        self.calls += 1
        return self.value


def records(stream):
    for line in stream:
        require(line.endswith(b'\n'), 'Original guarded-root trace is truncated')
        yield roles.strict_json(line)


def fixture_nonce(path):
    with gzip.open(path, 'rb') as stream:
        for row in records(stream):
            if row.get('label') != 'low-optional-loader-strings':
                continue
            low = bytes.fromhex(row['roots'][0]['before_hex'])[32:-32]
            require(len(low) == 1048576, 'Original random fixture low-memory extent differs')
            pointer = struct.unpack_from('<I', low, 0x1010)[0]
            require(pointer == 0x5000, 'Original optional command fixture moved')
            command = low[pointer:low.index(0, pointer)]
            prefix = b'disk-init=1 '
            require(command.startswith(prefix), 'Original optional command fixture prefix differs')
            return RecordedNonce(command[len(prefix):].decode('ascii')).value
    raise ValueError('Original optional loader-string fixture is missing')


class Payload:
    def __init__(self, before, row, original_record):
        require(type(before) is bytes and type(row) is dict and set(row) == {
            'allocation_address', 'payload_address', 'payload_bytes', 'allocation_bytes', 'before_hex', 'after_hex'},
            'Complete original guarded-root record differs')
        require(all(type(row[key]) is int for key in ('allocation_address', 'payload_address',
                    'payload_bytes', 'allocation_bytes')) and
            row['payload_bytes'] == len(before) and row['allocation_bytes'] == len(before) + 64 and
            0 < row['allocation_address'] < row['payload_address'] < 1 << 64 and
            row['payload_address'] == row['allocation_address'] + 32 and
            row['allocation_address'] + row['allocation_bytes'] <= 1 << 64,
            'Saved root address or guarded extent differs')
        require(type(row['before_hex']) is type(row['after_hex']) is str, 'Saved raw root encoding differs')
        raw_before, raw_after = bytes.fromhex(row['before_hex']), bytes.fromhex(row['after_hex'])
        require(len(raw_before) == len(raw_after) == len(before) + 64 and raw_before[32:-32] == before,
                'Complete original guarded preimage or postimage extent differs')
        self.before, self.after = raw_before, raw_after
        self.owner = types.SimpleNamespace(raw=raw_before)
        self.allocation, self.address, self.length = row['allocation_address'], row['payload_address'], len(before)
        self.original_record = original_record

    def payload(self):
        return self.owner.raw[32:-32]

    def record(self):
        return self.original_record(self)


def work_comparison_scope(low, extra, work, changed, status, canonical_bytes):
    """Count original comparisons, excluding every permitted scratch byte."""
    checked = bytearray(len(work))
    checked[:min(32, len(work))] = b'\1' * min(32, len(work))
    if status == 0:
        require(len(work) == 16384 and 0 <= canonical_bytes <= 3072, 'Successful work geometry differs')
        count = struct.unpack_from('<Q', changed, 11176)[0]
        require(count <= (16384 - 11200) // 16, 'Saved metadata span escapes the work root')
        receipt = changed[32:160]
        modules = struct.unpack_from('<Q', receipt, 24)[0]
        require(modules <= 64, 'Successful module count exceeds the original bound')
        mutable = [(32, 160), (160, 192 + struct.unpack_from('<Q', receipt, 48)[0]), (3776, 3800),
            (3800, 3800 + canonical_bytes), (6872, 6896 + canonical_bytes), (9968, 9984),
            (9984, 9984 + 32 + 16 * (modules + 1)), (11056, 11072), (11088, 11192),
            (11200, 11200 + 16 * count)]
        checked[:] = b'\1' * len(work)
        for first, last in mutable:
            require(0 <= first <= last <= len(work), 'Original allowed scratch span escapes its root')
            checked[first:last] = bytes(last - first)
        for first, last in ((32, 160), (3800, 3800 + canonical_bytes), (6896, 6896 + canonical_bytes)):
            checked[first:last] = b'\1' * (last - first)
    elif len(work) == 16384 and not any(work[32:160]):
        checked[32:160] = b'\1' * 128
    if len(low) != 1048576 or len(work) != 16384 or any(work[32:160]):
        checked[:] = b'\1' * len(work)
    if len(work) == 16384:
        end = struct.unpack_from('<Q', work, 24)[0]
        if end <= 0x5df000 and len(extra) != 0x5df000 - end:
            checked[:] = b'\1' * len(work)
    return dict(readonly_payload_bytes=len(low) + len(extra),
        work_bytes_with_original_semantic_or_preservation_check=sum(checked),
        work_scratch_bytes_without_original_value_oracle=len(work) - sum(checked))


class SavedCalls:
    def __init__(self, rows):
        self.rows = iter(rows)
        self.current = self.provisional = None
        self.pending = []
        self.original_record = None
        self.consumed = self.emitted = self.payload_bytes = self.guard_bytes = 0
        self.scopes = dict(readonly_payload_bytes=0,
            work_bytes_with_original_semantic_or_preservation_check=0,
            work_scratch_bytes_without_original_value_oracle=0)

    def peek(self):
        require(self.provisional is None, 'Previous raw-root observation is incomplete')
        if self.current is None:
            try:
                self.current = next(self.rows)
            except StopIteration:
                raise ValueError('Original boot-memory catalog is truncated') from None
        require(type(self.current) is dict and type(self.current.get('roots')) is list and
                len(self.current['roots']) == 3, 'Original three-root inventory differs')
        return self.current

    def root(self, raw):
        row = self.peek()
        require(len(self.pending) < 3 and self.original_record is not None, 'Original root order differs')
        result = Payload(raw, row['roots'][len(self.pending)], self.original_record)
        self.pending.append(result)
        return result

    def function(self, *arguments):
        row = self.peek()
        require(len(self.pending) == 3 and len(arguments) == 6 and all(type(value) is int for value in arguments) and
            type(row.get('abi_arguments')) is list and all(type(value) is int for value in row['abi_arguments']) and
            list(arguments) == row['abi_arguments'] and
            list(arguments) == [value for root in self.pending for value in (root.address, root.length)] and
            type(row.get('actual')) is int and 0 <= row['actual'] < 1 << 64 and
            type(row.get('canonical_bytes')) is int and 0 <= row['canonical_bytes'] <= 3072,
            'Original saved native ABI arguments or full-width result differ')
        if row['actual'] == 0:
            after = self.pending[2].after[32:-32]
            require(len(after) == 16384 and struct.unpack_from('<Q', after, 11176)[0] <= (16384 - 11200) // 16,
                    'Successful saved metadata span escapes the root')
        for root in self.pending:
            root.owner.raw = root.after
        self.payload_bytes += sum(root.length for root in self.pending)
        self.guard_bytes += 192
        values = [root.before[32:-32] for root in self.pending]
        scope = work_comparison_scope(*values, self.pending[2].payload(), row['actual'], row['canonical_bytes'])
        for name, value in scope.items():
            self.scopes[name] += value
        self.pending = []
        self.provisional, self.current = row, None
        self.consumed += 1
        return row['actual']

    def write(self, line):
        require(type(line) is str and line.endswith('\n') and len(line.splitlines()) == 1 and
            self.provisional is not None and self.consumed == self.emitted + 1 and
            same(roles.strict_json(line), self.provisional), 'Complete original raw-root observation differs')
        self.provisional = None
        self.emitted += 1
        return len(line)

    def finish(self):
        require(self.current is self.provisional is None and not self.pending and self.consumed == self.emitted,
                'Incomplete original boot-memory observation')
        try:
            next(self.rows)
        except StopIteration:
            return
        raise ValueError('Extra or repeated original boot-memory observation')


def copied(observer, session, nonce):
    generated, contract = sources(Path(observer.__file__).read_bytes())
    module = types.ModuleType('_boot_memory_original_payload_replay')
    module.__dict__.update({name: value for name, value in vars(observer).items() if not name.startswith('__')})
    module.secrets = nonce
    exec(compile(generated, '<original-boot-memory-readback>', 'exec'), module.__dict__)
    session.original_record = module.Root.record
    module.Root = session.root
    return module, generated, contract


def readback(observer, report, directory):
    path = Path(directory) / 'calls.jsonl.gz'
    before = roles.identity(path)
    require(report['trace'] == before, 'Original raw-root trace receipt differs')
    nonce = RecordedNonce(fixture_nonce(path))
    with gzip.open(path, 'rb') as stream:
        session = SavedCalls(records(stream))
        oracle, generated, contract = copied(observer, session, nonce)
        expected = dict(native_calls=0, accepted_calls=0, refusal_calls=0, replay_refusals=0, case_results=[])
        oracle.replay_original_body(session.function, session, expected)
        session.finish()
    require(all(same(report.get(name), value) for name, value in expected.items()) and
        (expected['native_calls'], expected['accepted_calls'], expected['refusal_calls'], expected['replay_refusals']) ==
        (105, 23, 59, 23) and type(report['exact_receipt_bytes']) is int and report['exact_receipt_bytes'] == 2944 and
        nonce.calls == 1 and roles.identity(path) == before, 'Original complete catalog, counts or trace identity differs')
    return dict(status='PASS', trace=before, source_oracle=contract,
        complete_ordered_original_catalog_replayed=True, complete_receipt_reuse_controls_replayed=23,
        complete_saved_records_replayed=session.consumed, complete_root_payload_bytes_saved_and_read=session.payload_bytes,
        saved_guard_preimage_bytes=session.guard_bytes, saved_guard_postimage_bytes=session.guard_bytes,
        complete_original_raw_guard_comparisons_replayed=True, exact_saved_native_argument_addresses_replayed=True,
        original_work_comparison_scope=session.scopes,
        arbitrary_success_or_refusal_scratch_values_qualified=False,
        saved_optional_loader_string_nonce=nonce.value, original_module_globals_changed=False,
        new_native_calls=0, new_hia_compiler_executions=0, new_guest_executions=0)
