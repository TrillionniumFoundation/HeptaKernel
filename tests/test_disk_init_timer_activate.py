#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify timer coordination using an independently observing host-only import."""
from __future__ import annotations

import argparse
import ast
import ctypes as C
import gzip
import json
import mmap
import os
from pathlib import Path
import shutil
import signal
import struct
import subprocess
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Timer-activate tests require assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import disk_init_timer_activate_build_support as native
from hia_object_snapshot import sealed_objects, verify_originals

DOUBLE = ROOT / 'tests/fixtures/disk_init_timer_activate_double.c'
sha, identity, elf = native.sha, native.identity, native.elf
MASK = (1 << 64) - 1
BAD_SHAPES = (0, 1, 15, 17, 16 + (1 << 32), MASK)
COUNTS = (0, 1, (1 << 32) + 3, (1 << 63) + 7, MASK)
PRIOR_STATUSES = (0, (1 << 63) + 31)
STATUS_VALUES = (0, 1, 22, (1 << 32) - 1, 1 << 32, (1 << 32) + 1,
                 1 << 63, (1 << 63) + 7, MASK - 21, MASK - 7, MASK - 1, MASK)
SCALARS = ((0, 0, 0), (1, 2, 3),
           (0xfedcba9876543210, 0xabcdef0123456789, 0x8787878712345678),
           (MASK, MASK - 1, MASK - 2), (1 << 32, 1 << 33, 1 << 34),
           (1 << 63, 1 << 62, 1 << 61),
           (0x1234567887654321, 0x9988776655443322, 0xabcdef0198765432))


def write_json(path, value):
    Path(path).write_text(json.dumps(value, indent=2, sort_keys=True) + '\n')


class Root:
    def __init__(self, raw):
        assert len(raw) == 16
        self.owner = C.create_string_buffer(self.guarded(raw), 80)
        self.pointer = C.addressof(self.owner) + 32

    @staticmethod
    def guarded(raw):
        assert len(raw) == 16
        return b'\x69' * 32 + bytes(raw) + b'\xb7' * 32

    def read(self):
        raw = self.owner.raw
        assert raw[:32] == b'\x69' * 32 and raw[-32:] == b'\xb7' * 32
        return raw[32:-32]


def expected_observations(events):
    assert len(events) <= 1 and all(len(event) == 5 for event in events)
    values = [len(events), 0, *(word for event in events for word in event)]
    return values + [0] * (42 - len(values))


def observed(library):
    raw = list(struct.unpack('<42Q', C.string_at(library.observations(), 336)))
    assert raw[1] == 0 and 0 <= raw[0] <= 1
    assert raw[2 + 5 * raw[0]:] == [0] * (40 - 5 * raw[0])
    return raw


def load_function(path):
    path = Path(path)
    library = C.CDLL(str(path))
    function = getattr(library, native.EXPORT)
    function.argtypes = [C.c_void_p, C.c_uint64, C.c_uint64, C.c_uint64, C.c_uint64]
    function.restype = C.c_uint64
    library.configure.argtypes = [C.c_void_p, C.c_uint64]
    library.configure.restype = None
    library.observations.argtypes = []
    library.observations.restype = C.c_void_p
    parsed = elf(path.read_bytes())
    section = parsed['sections']['.text']
    base = C.cast(function, C.c_void_p).value - parsed['symbols'][native.EXPORT]['value']

    def reread():
        assert C.string_at(base + section['address'], section['size']) == section['data']

    reread()
    return library, function, reread


def predict(before, length, state, descriptor, irq_top, status):
    assert len(before) == 16
    assert all(0 <= word <= MASK for word in (length, state, descriptor, irq_top, status))
    if length != 16:
        return MASK - 21, before, []
    count, prior_status = struct.unpack('<2Q', before)
    following = (count + 1) & MASK
    event = [state, descriptor, irq_top, following, prior_status]
    return status, struct.pack('<2Q', following, status), [event]


def serial_case(row):
    result, after, events = predict(row['before'], row['length'], row['state'],
                                   row['descriptor'], row['irq_top'], row['status'])
    return dict(name=row['name'], before_hex=row['before'].hex(), length=row['length'],
        state=row['state'], descriptor=row['descriptor'], irq_top=row['irq_top'],
        status=row['status'], expected_result=result, expected_after_hex=after.hex(),
        expected_observations=expected_observations(events))


def activation_cases():
    rows = []
    for ci, count in enumerate(COUNTS):
        for pi, prior in enumerate(PRIOR_STATUSES):
            for si, (state, descriptor, irq_top) in enumerate(SCALARS):
                for status in STATUS_VALUES:
                    rows.append(dict(name=f'timer-{ci}-{pi}-{si}-{status}',
                        before=struct.pack('<2Q', count, prior), length=16,
                        state=state, descriptor=descriptor, irq_top=irq_top, status=status))
    assert len(rows) == 840
    for length in BAD_SHAPES:
        rows.append(dict(name=f'shape-{length}', before=struct.pack('<2Q', MASK, 1 << 63),
            length=length, state=MASK, descriptor=MASK - 1, irq_top=MASK - 2, status=MASK))
    assert len(rows) == len({row['name'] for row in rows}) == 846
    return rows


def controls():
    """Compile signature-preserving wrong behavior that returns normally."""
    call = 'timer_status:u64 = call(timer_state,timer_descriptor,timer_top) {"function":"native_disk_init_timer_start"}'
    count = 'timer_counted:u32 = call(timer_observation,timer_count_at,timer_next) {"function":"timer_activate_write_word"}'
    store = 'timer_stored:u32 = call(timer_observation,timer_status_at,timer_status) {"function":"timer_activate_write_word"}'
    rows = [
        ('accept-long-shape', 'wanted:usize = const() {"value":16}',
         'wanted:usize = const() {"value":17}', dict(length=17)),
        ('truncate-shape', 'shape_ok:bool = compare.eq(actual,wanted)',
         'narrow:u32 = int.cast(actual) {"mode":"wrap"}\n'
         '  wide:usize = int.cast(narrow) {"mode":"wrap"}\n'
         '  shape_ok:bool = compare.eq(wide,wanted)', dict(length=(1 << 32) + 16)),
        ('write-before-shape', '  wanted:usize = const() {"value":16}',
         '  early_at:usize = const() {"value":0}\n'
         '  early_value:u64 = const() {"value":1}\n'
         '  early:u32 = call(observation,early_at,early_value) {"function":"timer_activate_write_word"}\n'
         '  wanted:usize = const() {"value":16}', dict(length=17)),
        ('omit-count', count, 'timer_counted:u32 = const() {"value":0}', {}),
        ('reset-count', 'timer_next:u64 = int.add.wrap(timer_count,timer_one)',
         'timer_next:u64 = const() {"value":1}', {}),
        ('double-count', 'timer_one:u64 = const() {"value":1}',
         'timer_one:u64 = const() {"value":2}', {}),
        ('wrong-count-offset', 'timer_count_at:usize = const() {"value":0}',
         'timer_count_at:usize = const() {"value":8}', {}),
        ('truncate-count', 'timer_next:u64 = int.add.wrap(timer_count,timer_one)',
         'low_count:u32 = int.cast(timer_count) {"mode":"wrap"}\n'
         '  low_one:u32 = const() {"value":1}\n'
         '  low_next:u32 = int.add.wrap(low_count,low_one)\n'
         '  timer_next:u64 = int.cast(low_next) {"mode":"wrap"}', {}),
        ('late-count', count + '\n  ' + call, call + '\n  ' + count, {}),
        ('clear-old-status', call,
         'early_at:usize = const() {"value":8}\n'
         '  early_zero:u64 = const() {"value":0}\n'
         '  early:u32 = call(timer_observation,early_at,early_zero) {"function":"timer_activate_write_word"}\n'
         '  ' + call, {}),
    ]
    for name in ('state', 'descriptor', 'top'):
        rows.append(('truncate-' + name, call,
            'low:u32 = int.cast(timer_' + name + ') {"mode":"wrap"}\n'
            '  wide:u64 = int.cast(low) {"mode":"wrap"}\n  ' +
            call.replace('timer_' + name, 'wide'), {}))
    for label, arguments in (
            ('swap-state-descriptor', 'timer_descriptor,timer_state,timer_top'),
            ('swap-state-top', 'timer_top,timer_descriptor,timer_state'),
            ('swap-descriptor-top', 'timer_state,timer_top,timer_descriptor')):
        rows.append((label, call, call.replace('timer_state,timer_descriptor,timer_top', arguments), {}))
    rows += [
        ('truncate-status', call, call.replace('timer_status:', 'full_status:') + '\n'
         '  low_status:u32 = int.cast(full_status) {"mode":"wrap"}\n'
         '  timer_status:u64 = int.cast(low_status) {"mode":"wrap"}', {}),
        ('omit-status', store, 'timer_stored:u32 = const() {"value":0}', {}),
        ('wrong-status-offset', 'timer_status_at:usize = const() {"value":8}',
         'timer_status_at:usize = const() {"value":0}', {}),
        ('zero-status', store, 'wrong_status:u64 = const() {"value":0}\n  ' +
         store.replace(',timer_status)', ',wrong_status)'), {}),
        ('truncate-return', '  ret(timer_status)',
         '  low_return:u32 = int.cast(timer_status) {"mode":"wrap"}\n'
         '  narrow_return:u64 = int.cast(low_return) {"mode":"wrap"}\n'
         '  ret(narrow_return)', {}),
        ('wrong-success-return', '  ret(timer_status)',
         '  wrong_return:u64 = const() {"value":1}\n  ret(wrong_return)', dict(status=0)),
        ('wrong-shape-return', 'shape_error:u64 = const() {"value":18446744073709551594}',
         'shape_error:u64 = const() {"value":0}', dict(length=17)),
        ('count-instead-of-status-return', '  ret(timer_status)', '  ret(timer_count)', {}),
    ]
    assert len(rows) == len({row[0] for row in rows}) == 24
    return rows


def control_case(name, changes):
    row = dict(name=name, before=struct.pack('<2Q', (1 << 32) + 3, (1 << 63) + 31),
        length=16, state=0xfedcba9876543210, descriptor=0xabcdef0123456789,
        irq_top=0x8787878712345678, status=(1 << 63) + (1 << 32) + 7)
    row.update(changes)
    return row


def inventory():
    return dict(schema='heptakernel.disk-init-timer-activate-cases.v1',
        guarded=[serial_case(row) for row in activation_cases()],
        null_and_protected_bad_shapes=list(BAD_SHAPES),
        compiled_controls=[serial_case(control_case(name, changes))
                           for name, _, _, changes in controls()])


def verify_saved(path):
    """Replay all complete roots and independent import-time observations."""
    path = Path(path)
    assert json.loads(path.with_name('case-inventory.json').read_bytes()) == inventory()
    planned = {row['name']: row for row in activation_cases()}
    variants = {name: control_case(name, changes) for name, _, _, changes in controls()}
    seen = set()
    original = rejected = altered = terminal_calls = control_terminals = 0
    with gzip.open(path, 'rt', encoding='utf-8') as stream:
        for line in stream:
            row = json.loads(line)
            name = row['name']
            assert name not in seen
            seen.add(name)
            case = variants[name] if row['compiled_control'] else planned[name]
            assert row['input'] == serial_case(case)
            before = bytes.fromhex(row['before_guarded_hex'])
            after = bytes.fromhex(row['after_guarded_hex'])
            assert before == Root.guarded(case['before'])
            assert len(after) == 80 and after[:32] == b'\x69' * 32 and after[-32:] == b'\xb7' * 32
            assert row['allocation_range'] == [row['address'] - 32, row['address'] + 48]
            result, expected, events = predict(case['before'], case['length'],
                case['state'], case['descriptor'], case['irq_top'], case['status'])
            observation = row['observations']
            assert len(observation) == 42 and observation[1] == 0 and 0 <= observation[0] <= 1
            assert observation[2 + 5 * observation[0]:] == [0] * (40 - 5 * observation[0])
            equal = (row['actual'] == result and after == Root.guarded(expected)
                     and observation == expected_observations(events))
            assert equal is not row['compiled_control'] and row['normal_return'] is True
            if row['compiled_control']:
                altered += 1
                control_terminals += observation[0]
            else:
                original += 1
                terminal_calls += observation[0]
                rejected += case['length'] != 16
    assert seen == set(planned) | set(variants)
    assert (original, rejected, altered, terminal_calls) == (846, 6, 24, 840)
    return dict(guarded_original_calls=original, guarded_shape_refusals=rejected,
        controlled_terminal_calls=terminal_calls, compiled_control_calls=altered,
        compiled_control_terminal_calls=control_terminals, every_root_and_guard_reread=True)


def protected_shapes(function, observer, output):
    reader, writer = os.pipe()
    child = os.fork()
    if child == 0:
        os.close(reader)
        signal.alarm(10)
        rows = []
        try:
            libc = C.CDLL(None)
            libc.mprotect.argtypes = [C.c_void_p, C.c_size_t, C.c_int]
            libc.mprotect.restype = C.c_int
            mapping = mmap.mmap(-1, 4096, prot=mmap.PROT_READ | mmap.PROT_WRITE)
            pointer = C.addressof(C.c_char.from_buffer(mapping))
            assert libc.mprotect(pointer, 4096, 0) == 0
            for kind, address in (('null', None), ('protected', pointer)):
                for length in BAD_SHAPES:
                    observer.configure(address, MASK)
                    attempt = dict(kind=kind, length=length, stage='before_call')
                    with (output / 'protected-attempts.jsonl').open('a') as stream:
                        stream.write(json.dumps(attempt) + '\n')
                    result = int(function(address, length, MASK, MASK - 1, MASK - 2))
                    observation = observed(observer)
                    assert result == MASK - 21 and observation == [0] * 42
                    row = dict(kind=kind, length=length, result=result, observations=observation)
                    rows.append(row)
                    with (output / 'protected-attempts.jsonl').open('a') as stream:
                        stream.write(json.dumps(dict(row, stage='returned')) + '\n')
            assert libc.mprotect(pointer, 4096, mmap.PROT_READ | mmap.PROT_WRITE) == 0
            mapping.close()
            os.write(writer, json.dumps(dict(status='PASS', native_calls=12, cases=rows,
                all_payload_pointers_inaccessible=True, controlled_terminal_calls=0,
                valid_pointer_provenance_qualified=False)).encode())
            os._exit(0)
        except BaseException as error:
            os.write(writer, json.dumps(dict(status='FAIL', error=repr(error), cases=rows)).encode())
            os._exit(1)
    os.close(writer)
    chunks = []
    while True:
        raw = os.read(reader, 65536)
        if not raw:
            break
        chunks.append(raw)
    os.close(reader)
    _, status = os.waitpid(child, 0)
    raw = b''.join(chunks)
    (output / 'protected-child.stdout').write_bytes(raw)
    assert os.waitstatus_to_exitcode(status) == 0, (status, raw)
    result = json.loads(raw)
    assert result['status'] == 'PASS' and result['native_calls'] == 12
    assert [(r['kind'], r['length']) for r in result['cases']] == [
        (kind, length) for kind in ('null', 'protected') for length in BAD_SHAPES]
    assert all(r['result'] == MASK - 21 and r['observations'] == [0] * 42 for r in result['cases'])
    write_json(output / 'protected-shapes.json', result)
    assert json.loads((output / 'protected-shapes.json').read_bytes()) == result
    return result


def source_paths():
    """Static local import closure, independent of ambient imported modules."""
    paths = {Path(__file__).resolve(), DOUBLE, *native.source_paths()}
    pending, seen = [Path(__file__).resolve()], set()
    while pending:
        path = pending.pop().resolve()
        if path in seen:
            continue
        assert path.is_relative_to(ROOT) and path.is_file()
        seen.add(path)
        for node in ast.walk(ast.parse(path.read_bytes())):
            names = []
            if isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module:
                names = [node.module, *(node.module + '.' + alias.name for alias in node.names)]
            for name in names:
                suffix = Path(*name.split('.')).with_suffix('.py')
                for candidate in (ROOT / suffix, ROOT / 'tools' / suffix, ROOT / 'tests' / suffix):
                    if candidate.is_file():
                        pending.append(candidate)
    return sorted(paths | seen)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--native-report', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args(); args.native_report = args.native_report.resolve()
    output = args.output.resolve(); output.mkdir(parents=True, exist_ok=False)
    report = dict(schema='heptakernel.disk-init-timer-activate-host.v1', status='FAIL',
        output=str(output), runtime_qualified=False, guest_executions=0,
        actual_privileged_terminal_calls=0, full_linux_acceptance='HOLD',
        ordinary_native_prelink=False, physical_authority_qualified=False,
        attempted_guarded_calls=0, attempted_control_calls=0, compiled_control_calls=0,
        cases=[])
    trace = None
    try:
        built = native.verify(json.loads(args.native_report.read_bytes()))
        report['native_report'] = identity(args.native_report)
        inputs = {str(path.relative_to(ROOT)): identity(path) for path in source_paths()}
        for name, row in inputs.items():
            target = output / 'inputs' / name; target.parent.mkdir(parents=True, exist_ok=True)
            raw = (ROOT / name).read_bytes(); assert sha(raw) == row['sha256']; target.write_bytes(raw)
        report['source_inputs'] = inputs
        tools = {}
        for name in ('cc', 'ld', 'nm'):
            path = shutil.which(name); assert path is not None, name
            tools[name] = identity(Path(path).resolve())
        tools['python'] = identity(Path(sys.executable).resolve())
        report['tools'] = tools
        commands = []; report['commands'] = commands
        def command(argv, *, pass_fds=()):
            argv = list(map(str, argv))
            run = subprocess.run(argv, capture_output=True, timeout=60, pass_fds=pass_fds)
            index = len(commands)
            stdout, stderr = output / f'command-{index}.stdout', output / f'command-{index}.stderr'
            stdout.write_bytes(run.stdout); stderr.write_bytes(run.stderr)
            commands.append(dict(argv=argv, returncode=run.returncode,
                                 stdout=identity(stdout), stderr=identity(stderr)))
            assert run.returncode == 0 and not run.stderr, commands[-1]
            return run.stdout
        double_objects = []
        for generation in range(2):
            path = output / f'controlled-terminals-{generation}.o'
            command([tools['cc']['path'], '-O2', '-fPIC', '-ffreestanding', '-fno-builtin',
                     '-fno-stack-protector', '-fno-ident', '-fno-asynchronous-unwind-tables',
                     '-fno-unwind-tables', '-Wall', '-Wextra', '-Werror',
                     '-c', DOUBLE, '-o', path])
            assert not command([tools['nm']['path'], '-u', path])
            double_objects.append(identity(path))
        assert Path(double_objects[0]['path']).read_bytes() == Path(double_objects[1]['path']).read_bytes()
        report['controlled_terminal_objects'] = double_objects
        double_object = Path(double_objects[0]['path'])
        def link_control(caller, destination):
            paths = [Path(caller['path']), double_object]
            hashes = [caller['object_sha256'], double_objects[0]['sha256']]
            assert native.contract.inspect_object(paths[0].read_bytes(),
                imports=native.IMPORTS, exports=native.EXPORTS) == caller['contract']
            with sealed_objects(paths, hashes) as sealed:
                command([tools['ld']['path'], '-shared', '-Bsymbolic', '-z', 'noexecstack',
                         '-o', destination, *sealed['paths']], pass_fds=sealed['descriptors'])
                verify_originals(paths, sealed['payloads'])
            assert not command([tools['nm']['path'], '-u', destination])
            binding = native.contract.linked_binding(paths[0].read_bytes(), destination,
                imports=native.IMPORTS, exports=native.EXPORTS)
            return dict(library=identity(destination), text_binding=binding,
                sealed_object_sha256=hashes, original_privileged_terminal_objects_linked=False,
                ordinary_native_prelink=False)
        linked = link_control(built['caller'], output / 'controlled-imports.so')
        report['controlled_library'] = linked
        report['controlled_import_kind'] = 'host-only C observation; original timer body absent'
        library, function, reread = load_function(linked['library']['path'])
        retained_libraries = [(library, reread)]
        write_json(output / 'case-inventory.json', inventory())
        report['case_inventory'] = identity(output / 'case-inventory.json')
        trace = gzip.GzipFile(filename=str(output / 'calls.jsonl.gz'), mode='wb',
                              compresslevel=6, mtime=0)
        def journal(row):
            with (output / 'attempts.jsonl').open('a', encoding='utf-8') as stream:
                stream.write(json.dumps(row, sort_keys=True) + '\n')
        def execute(case, *, chosen=None, observer=None, expect_difference=False):
            call = function if chosen is None else chosen
            observer = library if observer is None else observer
            root = Root(case['before'])
            expected_result, expected, events = predict(case['before'], case['length'],
                case['state'], case['descriptor'], case['irq_top'], case['status'])
            expected_events = expected_observations(events)
            observer.configure(root.pointer, case['status'])
            before_guarded = root.owner.raw
            attempt = dict(name=case['name'], input=serial_case(case),
                           compiled_control=expect_difference)
            journal(dict(attempt, stage='before_call'))
            actual = int(call(root.pointer, case['length'], case['state'], case['descriptor'], case['irq_top']))
            observation = observed(observer)
            after_guarded = root.owner.raw
            journal(dict(attempt, stage='returned', actual=actual,
                         after_sha256=sha(after_guarded), observations=observation))
            body = root.read()
            equal = actual == expected_result and body == expected and observation == expected_events
            assert equal is not expect_difference, (case['name'], actual, expected_result,
                                                   observation, expected_events)
            row = dict(attempt, actual=actual, observations=observation, normal_return=True,
                address=root.pointer,
                allocation_range=[C.addressof(root.owner), C.addressof(root.owner) + len(root.owner)],
                before_guarded_hex=before_guarded.hex(), after_guarded_hex=after_guarded.hex())
            trace.write((json.dumps(row, sort_keys=True) + '\n').encode()); trace.flush()
            if expect_difference:
                report['compiled_control_calls'] += 1
                return dict(name=case['name'], detected=True, normal_return=True,
                    actual=actual, expected=expected_result, guards_unchanged=True,
                    actual_root_sha256=sha(body), expected_root_sha256=sha(expected),
                    observations=observation, expected_observations=expected_events,
                    controlled_terminal_calls=observation[0])
            report['cases'].append(dict(name=case['name'], result=actual,
                controlled_terminal_calls=observation[0], length=case['length'],
                complete_root_bytes_compared=16, guard_bytes_compared=64))
        for case in activation_cases():
            report['attempted_guarded_calls'] += 1
            execute(case)
        assert len(report['cases']) == report['attempted_guarded_calls'] == 846
        assert sum(row['controlled_terminal_calls'] for row in report['cases']) == 840
        report['compiled_controls'] = []
        source = native.SOURCE.read_bytes(); compiler = built['caller']['compiler']
        for index, (name, old, new, changes) in enumerate(controls()):
            old, new = old.encode(), new.encode()
            assert source.count(old) == 1 and old != new, name
            changed = source.replace(old, new, 1)
            compiled = native.compile_source(output / f'control-{index}', compiler['path'],
                                             changed, name='control')
            assert compiled['compiler'] == compiler and compiled['empty_PATH_identical_compiles'] == 2
            linked_control = link_control(compiled, output / f'control-{index}.so')
            control_library, control_function, check_loaded = load_function(linked_control['library']['path'])
            retained_libraries.append((control_library, check_loaded))
            report['attempted_control_calls'] += 1
            result = execute(control_case(name, changes), chosen=control_function,
                             observer=control_library, expect_difference=True)
            report['compiled_controls'].append(dict(result, native=compiled, linked=linked_control,
                source_change=dict(before=old.decode(), after=new.decode())))
        report['protected_shapes'] = protected_shapes(function, library, output)
        trace.close(); trace = None
        replay = verify_saved(output / 'calls.jsonl.gz')
        assert report['attempted_control_calls'] == report['compiled_control_calls'] == len(controls()) == 24
        assert replay['compiled_control_terminal_calls'] == sum(
            row['controlled_terminal_calls'] for row in report['compiled_controls'])
        native.verify(built)
        assert identity(args.native_report) == report['native_report']
        assert identity(linked['library']['path']) == linked['library']
        assert native.contract.linked_binding(Path(built['caller']['path']).read_bytes(),
            linked['library']['path'], imports=native.IMPORTS,
            exports=native.EXPORTS) == linked['text_binding']
        for retained, check_loaded in retained_libraries:
            check_loaded()
        for row in report['compiled_controls']:
            compiled = row['native']; path = Path(compiled['path'])
            assert identity(row['linked']['library']['path']) == row['linked']['library']
            assert sha(path.read_bytes()) == compiled['object_sha256']
            assert identity(compiled['source']['path']) == compiled['source']
            assert sha(Path(compiled['source']['path']).read_bytes()) == compiled['source_sha256']
            assert compiled['compiler'] == compiler and identity(compiler['path']) == compiler
            assert native.contract.inspect_object(path.read_bytes(), imports=native.IMPORTS,
                exports=native.EXPORTS) == compiled['contract']
            assert native.contract.linked_binding(path.read_bytes(), row['linked']['library']['path'],
                imports=native.IMPORTS, exports=native.EXPORTS) == row['linked']['text_binding']
            for generation in range(2):
                assert (path.parent / f'compile-{generation}.stdout').read_bytes() == path.read_bytes()
                assert (path.parent / f'compile-{generation}.stderr').read_bytes() == b''
        assert set(inputs) == {str(path.relative_to(ROOT)) for path in source_paths()}
        for name, row in inputs.items():
            assert identity(ROOT / name) == row
            assert sha((output / 'inputs' / name).read_bytes()) == row['sha256']
        for row in [*tools.values(), *double_objects]:
            assert identity(row['path']) == row
        for row in commands:
            assert identity(row['stdout']['path']) == row['stdout']
            assert identity(row['stderr']['path']) == row['stderr']
        assert identity(output / 'case-inventory.json') == report['case_inventory']
        report.update(status='PASS', actual_coordinator_calls=858,
            guarded_original_calls=846, protected_bad_shape_calls=12,
            valid_controlled_cases=840, guarded_shape_refusals=6,
            controlled_terminal_calls=840, compiled_normal_return_controls=24,
            compiled_control_terminal_calls=replay['compiled_control_terminal_calls'],
            total_native_coordinator_calls=882,
            complete_root_bytes_per_guarded_call=16, guard_bytes_per_guarded_call=64,
            complete_root_bytes_compared=16*846, guard_bytes_compared=64*846,
            import_time_counter_and_old_status_observed=True,
            independent_trace_readback=replay,
            trace=identity(output / 'calls.jsonl.gz'), attempts=identity(output / 'attempts.jsonl'),
            protected_trace=identity(output / 'protected-shapes.json'),
            protected_attempts=identity(output / 'protected-attempts.jsonl'),
            all_sources_tools_objects_loaded_text_and_saved_roots_reread=True,
            original_terminal_objects_absent_from_host_images=True,
            compiled_controls_not_added_to_production_call_count=True,
            full_runtime_binding_and_stack_qualification_pending=True)
    except BaseException as error:
        report.update(status='FAIL', error=repr(error)); raise
    finally:
        if trace is not None:
            trace.close()
        write_json(output / 'report.json', report)
    print(json.dumps({key: report[key] for key in ('status', 'actual_coordinator_calls',
        'guarded_original_calls', 'protected_bad_shape_calls', 'controlled_terminal_calls',
        'compiled_normal_return_controls', 'total_native_coordinator_calls',
        'actual_privileged_terminal_calls', 'guest_executions')}))


if __name__ == "__main__":
    main()
