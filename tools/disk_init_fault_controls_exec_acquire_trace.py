#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read complete saved exec-acquisition catalogs without executing HIA.

The original pure models and complete case loops are copied byte-for-byte
into isolated namespaces. Ordinary-host native output is supplied by saved
traces. Retained ext2 snapshots are independently opened by read-only debugfs
processes. Original module globals, validators and reports remain unchanged.
"""
from __future__ import annotations

import ast
import builtins
import dis
import gzip
import hashlib
import json
import lzma
from pathlib import Path
import random
import struct
import subprocess
import textwrap
import types

import disk_init_fault_controls_matrix_support as roles

require = roles.require
MASK = (1 << 64) - 1
DISK, WORK, IMAGE = 4194304, 512, 65536
SOURCE_PINS = {
    'fetch': ('tests/test_disk_init_exec_fetch.py',
              'b94191286298f69562229c2dfdea522c9d4777ecafbd169813353a8209f10e30'),
    'prepare': ('tests/test_disk_init_exec_prepare.py',
                '72613baf4c2d49847e1b0b9c021c37dbb8d03eae2582f891eb5344ad3f51a3be'),
}


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def same_json(left, right):
    return json.dumps(left, sort_keys=True, separators=(',', ':'), allow_nan=False) == \
        json.dumps(right, sort_keys=True, separators=(',', ':'), allow_nan=False)


def observer_source(kind, raw):
    """Retain the full ordered original case loop and its independent models."""
    require(kind in SOURCE_PINS and sha(raw) == SOURCE_PINS[kind][1],
            'Original exec observer identity differs')
    text = raw.decode()
    tree = ast.parse(text)
    functions = {n.name: n for n in tree.body if isinstance(n, ast.FunctionDef)}
    body = next(n.body for n in functions['main'].body if isinstance(n, ast.Try))
    if kind == 'prepare':
        selected = next(n.body for n in body if isinstance(n, ast.With) and
                        'gzip.open' in ast.get_source_segment(text, n.items[0].context_expr))
        names = ('put', 'fixed_layout', 'expected', 'real_cases')
        arguments = 'function, control_function, controlled, rows, report, trace'
    else:
        first = next(i for i, n in enumerate(body) if isinstance(n, ast.For) and
                     isinstance(n.target, ast.Tuple) and
                     [x.id for x in n.target.elts] == ['root_index', 'required'])
        last = next(i for i, n in enumerate(body) if isinstance(n, ast.For) and
                    isinstance(n.target, ast.Name) and n.target.id == 'block_size')
        require(first < last, 'Original complete fetch catalog boundary differs')
        selected = body[first:last + 1]
        names = ('expected', 'expected_trace')
        arguments = 'seed, run, output, frozen, report, double_fn, real_fn, base_disk'
    lines = text.splitlines(keepends=True)
    original = ''.join(lines[selected[0].lineno - 1:selected[-1].end_lineno])
    loop = 'def replay_original_catalog(' + arguments + '):\n' + \
           textwrap.indent(textwrap.dedent(original), '    ')
    require(ast.dump(ast.Module(body=ast.parse(loop).body[0].body, type_ignores=[]), include_attributes=False) ==
            ast.dump(ast.Module(body=selected, type_ignores=[]), include_attributes=False),
            'Original full catalog AST changed')
    pieces = {name: ast.get_source_segment(text, functions[name]) for name in names}
    generated = ('\n\n'.join(pieces.values()) + '\n\n' + loop).encode()
    contract = dict(original_bytes=len(raw), original_sha256=sha(raw),
        unchanged_models={name: dict(bytes=len(value.encode()), sha256=sha(value.encode()))
                          for name, value in pieces.items()},
        complete_original_catalog=dict(bytes=len(original.encode()), sha256=sha(original.encode())),
        generated_source=dict(bytes=len(generated), sha256=sha(generated)),
        complete_original_catalog_ast_preserved=True, original_module_globals_changed=False,
        original_native_call_transport_replaced_by_saved_observation_reader=True)
    return generated, contract


def observer_copy(kind, observer):
    generated, contract = observer_source(kind, Path(observer.__file__).read_bytes())
    module = types.ModuleType('_saved_exec_' + kind)
    module.__dict__.update(MASK=MASK, DISK=DISK, WORK=WORK, IMAGE=IMAGE,
                           hashlib=hashlib, struct=struct, random=random, json=json)
    for name in ('images', 'admission', 'words', 'sha'):
        if hasattr(observer, name):
            module.__dict__[name] = getattr(observer, name)
    exec(compile(generated, '<original-exec-catalog>', 'exec'), module.__dict__)
    return module, generated, contract


def validate_globals(module):
    """Reject missing dependencies before consuming any saved native record."""
    pending = [value.__code__ for value in module.__dict__.values()
               if isinstance(value, types.FunctionType) and value.__globals__ is module.__dict__]
    while pending:
        code = pending.pop()
        for instruction in dis.get_instructions(code):
            if instruction.opname == 'LOAD_GLOBAL':
                name = instruction.argval
                require(name in module.__dict__ or hasattr(builtins, name),
                        'Original copied observer has an unbound global: ' + name)
        pending.extend(value for value in code.co_consts if isinstance(value, types.CodeType))


def prepare_expected(observer, function, case, index, library=None):
    """Recompute all original row fields from the case, never its saved outputs."""
    require(function in ('real', 'controlled') and (library is not None) == (function == 'controlled'),
            'Original prepare provider role differs')
    image = case['image']
    runtime = bytearray((31 * i + index + 7) & 255 for i in range(512))
    startup = bytes((43 * i + index + 11) & 255 for i in range(152))
    lengths = case.get('lengths', [len(image), 512, 152])
    observer.put(runtime, 160, case.get('declared', lengths[0]))
    observer.put(runtime, 72, case.get('count', 0))
    before = [image, bytes(runtime), startup]
    control = case.get('control')
    result, after, calls = observer.expected(image, runtime, startup, lengths, control=control)
    return dict(label=case['label'], status='PASS', expected=result, actual=result,
        controlled_providers=control, expected_calls=calls,
        instrumented_calls=calls if library is not None else None,
        roots_physically_disjoint=True, complete_root_bytes_compared=sum(map(len, after)),
        before_hex=[raw.hex() for raw in before], after_hex=[raw.hex() for raw in after],
        guard_bytes_compared=192, declared_lengths=lengths)


class PrepareTrace:
    def __init__(self, stream):
        self.stream = stream
        self.count = 0
        self.saved_root_postimage_bytes = 0

    def write(self, expected_line):
        actual = self.stream.readline()
        require(actual.endswith(b'\n'), 'Saved prepare trace is truncated')
        expected, row = roles.strict_json(expected_line), roles.strict_json(actual)
        require(same_json(row, expected), 'Saved prepare catalog, preimage, postimage or result differs')
        self.count += 1
        self.saved_root_postimage_bytes += sum(len(bytes.fromhex(x)) for x in row['after_hex'])
        return len(expected_line)

    def finish(self):
        require(self.stream.read(1) == b'', 'Saved prepare trace has extra records')


def prepare_readback(observer, report, directory):
    path = Path(directory) / 'calls.jsonl.gz'
    receipt = roles.identity(path)
    require(same_json(report.get('trace'), receipt), 'Saved prepare trace receipt differs')
    copied, generated, contract = observer_copy('prepare', observer)
    copied.invoke = lambda function, case, index, library=None: prepare_expected(
        copied, function, case, index, library)
    validate_globals(copied)
    rows, counters = [], dict(real_coordinator_calls=0, controlled_coordinator_calls=0)
    with gzip.open(path, 'rb') as stream:
        trace = PrepareTrace(stream)
        copied.replay_original_catalog('real', 'controlled', True, rows, counters, trace)
        trace.finish()
    real = [row for row in rows if row['controlled_providers'] is None]
    totals = dict(counters, schema='heptakernel.disk-init-exec-prepare-host.v1', status='PASS',
        runtime_qualified=False, guest_executions=0, full_linux_acceptance='HOLD',
        native_calls=len(rows), successful_real_cases=sum(row['actual'] == 0 for row in real),
        real_load_refusals=sum(0 < row['actual'] < 33 for row in real),
        real_layout_refusals=sum(row['actual'] == MASK - 7 for row in real),
        shape_or_size_refusals=sum(row['actual'] == MASK - 21 for row in real),
        real_expected_provider_entries={name: sum(name in row['expected_calls'] for row in real)
                                        for name in ('load', 'layout')},
        controlled_instrumented_provider_entries={name: sum(name in row['instrumented_calls'] for row in rows
                                                           if row['instrumented_calls'] is not None)
                                                 for name in ('load', 'layout')},
        complete_root_bytes_compared=sum(row['complete_root_bytes_compared'] for row in rows),
        full_u32_load_statuses_preserved=True, layout_statuses_mapped_to_enoexec=True,
        complete_roots_and_guards_compared=True, all_source_tool_and_native_inputs_reread=True,
        complete_loaded_text_unchanged=True, original_provider_objects_preserved=True)
    require(all(same_json(report.get(key), value) for key, value in totals.items()),
            'Original prepare aggregate or scope differs')
    require(same_json(roles.identity(path), receipt), 'Saved prepare trace changed during replay')
    return dict(status='PASS', original_observer=contract, recomputed_original_measurements=totals,
        complete_ordered_records=trace.count, saved_root_postimage_bytes=trace.saved_root_postimage_bytes,
        saved_canary_bytes=0, saved_root_addresses=False, live_root_disjointness_reobserved=False,
        original_live_guard_assertions_preserved=True, new_hia_native_calls=0, new_guest_executions=0), generated


class ReadonlyExt2:
    """Run external reference reads against each exact retained disk snapshot."""
    def __init__(self, observer, report, directory, output):
        self.observer, self.report = observer, report
        self.directory, self.output = Path(directory), Path(output)
        self.output.mkdir(parents=True, exist_ok=False)
        self.debugfs = report['tools']['debugfs']
        roles.read_receipt(self.debugfs)
        self.commands = []
        self.identities = []

    def fixture(self, directory, block_size, seed, frozen):
        require(Path(directory) == self.directory / f'ext2-{block_size}' and block_size in (1024, 4096),
                'Original ext2 fixture role differs')
        require(frozen == self.report['frozen_monotonic_ns'], 'Original fixture freeze instant differs')
        return dict(directory=Path(directory), block_size=block_size, seed=seed)

    def command(self, label, disk, request):
        require(type(request) is str and not request.startswith(('write ', 'rm ', 'mkdir ')),
                'Reference reader must remain read-only')
        before = roles.identity(disk)
        argv = [self.debugfs['path'], '-R', request, str(disk)]
        result = subprocess.run(argv, env={'LC_ALL': 'C', 'MKE2FS_CONFIG': '/dev/null'},
                                capture_output=True, timeout=90)
        stdout, stderr = self.output / (label + '.stdout'), self.output / (label + '.stderr')
        stdout.write_bytes(result.stdout); stderr.write_bytes(result.stderr)
        row = dict(argv=argv, returncode=result.returncode, disk=before,
                   stdout=roles.identity(stdout), stderr=roles.identity(stderr),
                   environment={'LC_ALL': 'C', 'MKE2FS_CONFIG': '/dev/null'},
                   disk_after=roles.identity(disk))
        self.commands.append(row)
        (self.output / 'commands.json').write_text(json.dumps(self.commands, sort_keys=True, indent=2) + '\n')
        require(row['disk_after'] == before, 'Read-only reference changed the retained disk copy')
        require(result.returncode == 0, 'Read-only debugfs reference process failed')
        return result.stdout, result.stderr

    def cases(self, fixture):
        block_size, directory, seed = fixture['block_size'], fixture['directory'], fixture['seed']
        words = self.observer.words
        directory_disk = None
        for suffix in [*(f'size-{n}' for n in (0, 1, 37, 4095, 4096, 65535, 65536, 65537)),
                       'missing', 'directory', 'bad-super-magic']:
            label = f'ext2-{block_size}-{suffix}'
            compressed = directory / (label + '.ext2.xz')
            snapshot = roles.identity(compressed)
            raw = lzma.decompress(roles.read_receipt(snapshot))
            require(len(raw) == DISK, 'Retained ext2 snapshot length differs')
            require(1024 << struct.unpack_from('<I', raw, 1048)[0] == block_size,
                    'Retained ext2 block geometry differs')
            disk = self.output / (label + '.ext2')
            disk.write_bytes(raw)
            stdout, stderr = self.command(label + '-stat', disk, 'stat /bin/init')
            if suffix.startswith('size-'):
                size = int(suffix[5:])
                payload = hashlib.shake_256(seed + words(block_size, size)).digest(size)
                require((directory / f'payload-{size}.bin').read_bytes() == payload and
                        (directory / f'dump-{size}.bin').read_bytes() == payload,
                        'Original independently generated file payload differs')
                metadata = self.observer.fixtures.debugfs_metadata(stdout.decode(), block_size)
                original = self.observer.fixtures.debugfs_metadata(
                    (directory / f'stat-{size}.stdout').read_text(), block_size)
                require(metadata == original and metadata[1] & 0o170000 == 0o100000 and metadata[2] == size,
                        'Retained snapshot file metadata differs from independent reference')
                dump = self.output / (label + '.dump')
                self.command(label + '-dump', disk, 'dump /bin/init ' + self.observer.fixtures._quote(dump))
                require(dump.read_bytes() == payload, 'Retained snapshot file bytes differ from seed-derived payload')
                values = (48, words(*metadata), size, payload if size <= IMAGE else b'')
            elif suffix == 'missing':
                require(stdout == b'' and b'File not found by ext2_lookup' in stderr,
                        'Independent reference did not establish missing init path')
                values = (MASK - 1, b'', 0, b'')
            elif suffix == 'directory':
                metadata = self.observer.fixtures.debugfs_metadata(stdout.decode(), block_size)
                original = self.observer.fixtures.debugfs_metadata((directory / 'stat-directory.stdout').read_text(), block_size)
                require(metadata == original and metadata[1] & 0o170000 == 0o040000,
                        'Independent directory reference differs')
                directory_disk = raw
                values = (48, words(*metadata), MASK - 20, b'')
            else:
                require(directory_disk is not None and directory_disk[1080:1082] == b'\x53\xef' and
                        raw == directory_disk[:1080] + b'\0\0' + directory_disk[1082:] and
                        stdout == b'' and b'Bad magic number' in stderr,
                        'Independent malformed-superblock reference differs')
                values = (MASK - 4, b'', 0, b'')
            require(roles.identity(compressed) == snapshot, 'Original compressed disk changed during readback')
            self.identities.append(dict(original=snapshot, reference_disk=roles.identity(disk),
                                        full_raw_bytes_read=DISK))
            yield dict(name=label, disk=raw, disk_snapshot=snapshot, stat_return=values[0],
                       stat_reply=values[1], read_return=values[2], read_payload=values[3])

    def finish(self):
        roles.read_receipt(self.debugfs)
        require(len(self.identities) == 22 and len(self.commands) == 38,
                'Complete read-only ext2 reference catalog was not executed')
        return dict(tool=self.debugfs, commands=self.commands, snapshots=self.identities,
                    new_debugfs_reference_processes=len(self.commands),
                    new_hia_native_calls=0, new_guest_executions=0)


class FetchTrace:
    def __init__(self, stream, report, seed):
        self.stream, self.report, self.seed = stream, report, seed
        self.rows = []
        self.postimage_bytes = self.import_trace_bytes = 0

    def run(self, name, function, disk, result, work_after, image_after, *,
            prefix=None, work=None, lengths=None, config=None, trace=None, extra=None):
        require(function in ('controlled', 'real') and (config is not None) == (function == 'controlled'),
                'Original fetch provider role differs')
        prefix = hashlib.shake_256(self.seed + name.encode()).digest(256) if prefix is None else prefix
        before = prefix + bytes(256) if work is None else work
        sizes = lengths or (DISK, WORK, IMAGE)
        imported = trace if config is not None else b''
        require(type(imported) is bytes and len(imported) == (256 if config is not None else 0),
                'Original imported-call trace geometry differs')
        index = len(self.rows)
        payload = struct.pack('<6Q', index, result, WORK, IMAGE, len(imported), DISK) + \
                  work_after + image_after + imported
        require(self.stream.read(len(payload)) == payload,
                'Saved fetch return, complete memory postimage or imported-call observation differs')
        expected = dict(index=index, name=name, status='PASS',
            provider='controlled-C-double' if config is not None else 'retained-native-HIA-parser',
            result=result, root_lengths=list(sizes), complete_root_bytes_compared=DISK + WORK + IMAGE,
            disk_sha256=sha(disk), context_before_sha256=sha(before), context_after_sha256=sha(work_after),
            image_after_sha256=sha(image_after), observation_sha256=sha(payload), observation_bytes=len(payload),
            import_trace_sha256=sha(imported), input_prefix_hex=prefix.hex())
        if extra:
            expected.update(extra)
        require(index < len(self.report['cases']) and same_json(self.report['cases'][index], expected),
                'Saved fetch case order, metadata or complete observation hash differs')
        self.rows.append(expected)
        self.postimage_bytes += WORK + IMAGE
        self.import_trace_bytes += len(imported)

    def finish(self):
        require(self.stream.read(1) == b'' and len(self.rows) == len(self.report['cases']),
                'Saved fetch observations contain extra or missing records')


def fetch_readback(observer, report, directory, reference_output):
    directory = Path(directory)
    seed = roles.read_receipt(report['seed'])
    require(len(seed) == 32 and report['seed'] == roles.identity(directory / 'seed.bin'), 'Fetch seed differs')
    path = directory / 'native-observations.bin.gz'
    receipt = roles.identity(path)
    require(same_json(report.get('observations'), receipt), 'Saved fetch observation receipt differs')
    copied, generated, contract = observer_copy('fetch', observer)
    reference = ReadonlyExt2(observer, report, directory, reference_output)
    copied.make_fixture, copied.real_cases = reference.fixture, reference.cases
    validate_globals(copied)
    with gzip.open(path, 'rb') as stream:
        trace = FetchTrace(stream, report, seed)
        copied.replay_original_catalog(seed, trace.run, directory, report['frozen_monotonic_ns'],
                                       {'cases': trace.rows}, 'controlled', 'real', bytes(DISK))
        trace.finish()
    real = sum(row['provider'] == 'retained-native-HIA-parser' for row in trace.rows)
    totals = dict(schema='heptakernel.disk-init-exec-fetch-native-qualification.v1', status='PASS',
        runtime_qualified=False, guest_executions=0, full_linux_acceptance='HOLD', all_source_inputs_reread=True,
        total_cases=len(trace.rows), real_parser_cases=real, controlled_parser_cases=len(trace.rows) - real,
        complete_root_bytes_compared=len(trace.rows) * (DISK + WORK + IMAGE),
        actual_native_caller_object_unchanged=True, original_parser_body_and_object_unchanged=True,
        source_qualification_gates_unchanged=True,
        scope='bounded init-file acquisition; controlled double results are separate from real ext2 parser cases')
    require(all(same_json(report.get(key), value) for key, value in totals.items()),
            'Original fetch aggregate or scope differs')
    require(roles.identity(path) == receipt, 'Original fetch observations changed during replay')
    return dict(status='PASS', original_observer=contract, recomputed_original_measurements=totals,
        complete_ordered_records=len(trace.rows), saved_root_postimage_bytes=trace.postimage_bytes,
        saved_import_observation_bytes=trace.import_trace_bytes,
        saved_disk_postimage_bytes=0, original_live_readonly_disk_comparison_preserved=True,
        saved_canary_bytes=0, new_hia_native_calls=0, new_guest_executions=0,
        independent_ext2_readback=reference.finish()), generated
