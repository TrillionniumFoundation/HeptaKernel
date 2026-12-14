#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify activation coordination with controlled C imports and no privileged execution."""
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
    raise SystemExit('Activation-start tests require assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import disk_init_activation_start_build_support as native
from hia_object_snapshot import sealed_objects, verify_originals

DOUBLE = ROOT / 'tests/fixtures/disk_init_activation_start_double.c'
sha, identity, elf = native.sha, native.identity, native.elf


def write_json(path, value):
    Path(path).write_text(json.dumps(value, indent=2, sort_keys=True) + '\n')


class Root:
    def __init__(self, raw):
        assert len(raw) == 32
        self.owner = C.create_string_buffer(self.guarded(raw), 96)
        self.pointer = C.addressof(self.owner) + 32

    @staticmethod
    def guarded(raw):
        assert len(raw) == 32
        return b'\x69' * 32 + bytes(raw) + b'\xb7' * 32

    def read(self):
        raw = self.owner.raw
        assert raw[:32] == b'\x69' * 32 and raw[-32:] == b'\xb7' * 32
        return raw[32:-32]


def expected_observations(events):
    assert len(events) <= 2 and all(len(event) == 6 for event in events)
    values = [len(events), 0, *(word for event in events for word in event)]
    return values + [0] * (50 - len(values))


def observed(library):
    raw = list(struct.unpack('<50Q', C.string_at(library.observations(), 400)))
    assert raw[1] == 0 and 0 <= raw[0] <= 2
    assert raw[2 + 6 * raw[0]:] == [0] * (48 - 6 * raw[0])
    return raw


def load_function(path):
    path = Path(path); library = C.CDLL(str(path))
    function = getattr(library, native.EXPORT)
    function.argtypes = [C.c_void_p, C.c_uint64, C.c_uint64, C.c_uint16]
    function.restype = C.c_uint64
    library.configure.argtypes = [C.c_void_p, C.c_uint64, C.c_uint64]
    library.configure.restype = None
    library.observations.argtypes = []
    library.observations.restype = C.c_void_p
    parsed = elf(path.read_bytes()); section = parsed['sections']['.text']
    base = C.cast(function, C.c_void_p).value - parsed['symbols'][native.EXPORT]['value']
    def reread():
        assert C.string_at(base + section['address'], section['size']) == section['data']
    reread()
    return library, function, reread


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


def serial_case(row):
    result, after, events = predict(row['before'], row['length'], row['idtr'],
                                   row['selector'], row['idt_status'], row['tss_status'])
    return dict(name=row['name'], before_hex=row['before'].hex(), length=row['length'],
        idtr=row['idtr'], selector=row['selector'], idt_status=row['idt_status'],
        tss_status=row['tss_status'], expected_result=result,
        expected_after_hex=after.hex(), expected_observations=expected_observations(events))


def inventory():
    return dict(schema='heptakernel.disk-init-activation-start-cases.v1',
        guarded=[serial_case(row) for row in activation_cases()],
        protected_bad_shapes=list(BAD_SHAPES),
        compiled_controls=[serial_case(control_case(name, changes))
                           for name, _, _, changes in controls()])


def verify_saved(path):
    """Reread every exact input, final root, guard and import-time observation."""
    path = Path(path)
    assert json.loads(path.with_name('case-inventory.json').read_bytes()) == inventory()
    planned = {row['name']: row for row in activation_cases()}
    variants = {name: control_case(name, changes) for name, _, _, changes in controls()}
    assert len(variants) == 34 and not (set(planned) & set(variants))
    seen = set(); original = rejected = altered = terminal_calls = control_terminals = 0
    with gzip.open(path, 'rt', encoding='utf-8') as stream:
        for line in stream:
            row = json.loads(line)
            name = row['name']; assert name not in seen; seen.add(name)
            case = variants[name] if row['compiled_control'] else planned[name]
            assert row['input'] == serial_case(case)
            before = bytes.fromhex(row['before_guarded_hex'])
            after = bytes.fromhex(row['after_guarded_hex'])
            assert before == Root.guarded(case['before'])
            assert len(after) == 96
            assert after[:32] == b'\x69' * 32 and after[-32:] == b'\xb7' * 32
            assert row['allocation_range'] == [row['address'] - 32, row['address'] + 64]
            result, expected, events = predict(case['before'], case['length'], case['idtr'],
                                               case['selector'], case['idt_status'], case['tss_status'])
            observations = row['observations']
            assert len(observations) == 50 and observations[1] == 0 and 0 <= observations[0] <= 2
            assert observations[2 + 6 * observations[0]:] == [0] * (48 - 6 * observations[0])
            equal = (row['actual'] == result and after == Root.guarded(expected)
                     and observations == expected_observations(events))
            assert equal is not row['compiled_control'] and row['normal_return'] is True
            if row['compiled_control']:
                altered += 1; control_terminals += observations[0]
            else:
                original += 1; terminal_calls += observations[0]
                rejected += case['length'] != 32
    assert seen == set(planned) | set(variants)
    assert (original, rejected, altered, terminal_calls) == (926, 6, 34, 1400)
    return dict(guarded_original_calls=original, guarded_shape_refusals=rejected,
                controlled_terminal_calls=terminal_calls, compiled_control_calls=altered,
                compiled_control_terminal_calls=control_terminals,
                exact_fixed_inventory_replayed=True, full_root_and_guards_replayed=True,
                all_import_time_states_replayed=True, native_calls_added=0)


def protected_shapes(function, observer, output):
    """A child must refuse every malformed shape before touching inaccessible memory."""
    reader, writer = os.pipe()
    child = os.fork()
    if child == 0:
        os.close(reader); signal.alarm(30); rows = []
        try:
            libc = C.CDLL(None, use_errno=True)
            libc.mprotect.argtypes = [C.c_void_p, C.c_size_t, C.c_int]
            libc.mprotect.restype = C.c_int
            mapping = mmap.mmap(-1, 4096, prot=mmap.PROT_READ | mmap.PROT_WRITE)
            pointer = C.addressof(C.c_char.from_buffer(mapping))
            assert libc.mprotect(pointer, 4096, 0) == 0
            for length in BAD_SHAPES:
                observer.configure(pointer, 0, MASK)
                with (output / 'protected-attempts.jsonl').open('a', encoding='utf-8') as stream:
                    stream.write(json.dumps(dict(length=length, stage='before_call')) + '\n')
                result = int(function(pointer, length, MASK, 0xbeef))
                observation = observed(observer)
                assert result == MASK - 21 and observation == [0] * 50
                row = dict(length=length, result=result, observations=observation)
                rows.append(row)
                with (output / 'protected-attempts.jsonl').open('a', encoding='utf-8') as stream:
                    stream.write(json.dumps(dict(row, stage='returned')) + '\n')
            assert libc.mprotect(pointer, 4096, mmap.PROT_READ | mmap.PROT_WRITE) == 0
            mapping.close()
            payload = dict(status='PASS', native_calls=len(rows), cases=rows,
                all_payload_pointers_inaccessible=True, controlled_terminal_calls=0,
                valid_pointer_provenance_qualified=False)
            os.write(writer, json.dumps(payload, sort_keys=True).encode()); os._exit(0)
        except BaseException as error:
            os.write(writer, json.dumps(dict(status='FAIL', error=repr(error),
                                             native_calls=len(rows), cases=rows)).encode())
            os._exit(1)
    os.close(writer); raw = os.read(reader, 65536); os.close(reader)
    _, status = os.waitpid(child, 0)
    (output / 'protected-child.stdout').write_bytes(raw)
    assert os.waitstatus_to_exitcode(status) == 0, (status, raw)
    result = json.loads(raw)
    assert result['status'] == 'PASS' and result['native_calls'] == 6
    assert [row['length'] for row in result['cases']] == list(BAD_SHAPES)
    assert all(row['result'] == MASK - 21 and row['observations'] == [0] * 50
               for row in result['cases'])
    write_json(output / 'protected-shapes.json', result)
    assert json.loads((output / 'protected-shapes.json').read_bytes()) == result
    return result


MASK = (1 << 64) - 1
STATUS_VALUES = (0, 1, 22, (1 << 32) - 1, 1 << 32, (1 << 32) + 1,
                 1 << 63, (1 << 63) + 7, MASK - 21, MASK - 7, MASK - 1, MASK)
COUNTER_PAIRS = ((0, 7), (1, MASK), ((1 << 32) + 3, 1 << 63), (MASK, MASK - 1))
PRIOR_STATUS_PAIRS = ((0, MASK), ((1 << 63) + 31, (1 << 32) + 0x1234))
SCALAR_VECTORS = ((0, 0), (1, 1), (0xfedcba9876543210, 0xbeef),
                  (MASK, 0xffff), (1 << 63, 0x100))
BAD_SHAPES = (0, 1, 31, 33, 32 + (1 << 32), MASK)


def predict(before, length, idtr, selector, idt_status, tss_status):
    assert len(before) == 32 and 0 <= idtr <= MASK and 0 <= selector <= 0xffff
    words = list(struct.unpack('<4Q', before))
    events = []
    if length != 32:
        return MASK - 21, before, events
    words[0] = (words[0] + 1) & MASK
    events.append([1, idtr, *words])
    words[1] = idt_status
    if idt_status != 0:
        return idt_status, struct.pack('<4Q', *words), events
    words[2] = (words[2] + 1) & MASK
    events.append([2, selector, *words])
    words[3] = tss_status
    return tss_status, struct.pack('<4Q', *words), events


def activation_cases():
    rows = []
    for count_index, counts in enumerate(COUNTER_PAIRS):
        for prior_index, statuses in enumerate(PRIOR_STATUS_PAIRS):
            before = struct.pack('<4Q', counts[0], statuses[0], counts[1], statuses[1])
            for scalar_index, (idtr, selector) in enumerate(SCALAR_VECTORS):
                for status in STATUS_VALUES:
                    rows.append(dict(name=f'tss-{count_index}-{prior_index}-{scalar_index}-{status}',
                        before=before, length=32, idtr=idtr, selector=selector,
                        idt_status=0, tss_status=status))
                for status in STATUS_VALUES[1:]:
                    rows.append(dict(name=f'idt-refusal-{count_index}-{prior_index}-{scalar_index}-{status}',
                        before=before, length=32, idtr=idtr, selector=selector,
                        idt_status=status, tss_status=MASK - 7))
    assert len(rows) == 920
    for length in BAD_SHAPES:
        rows.append(dict(name=f'shape-{length}',
            before=struct.pack('<4Q', MASK, 1 << 63, MASK - 1, (1 << 32) + 0x1234),
            length=length, idtr=MASK, selector=0xbeef, idt_status=0, tss_status=MASK))
    assert len(rows) == len({row['name'] for row in rows}) == 926
    assert sum(len(predict(row['before'], row['length'], row['idtr'], row['selector'],
                           row['idt_status'], row['tss_status'])[2]) for row in rows) == 1400
    return rows


def controls():
    """Each variant preserves imports and returns within the allocated root."""
    return [
        ('accept-long-shape', 'wanted:usize = const() {"value":32}',
         'wanted:usize = const() {"value":33}', dict(length=33)),
        ('accept-short-shape', 'wanted:usize = const() {"value":32}',
         'wanted:usize = const() {"value":31}', dict(length=31, idt_status=1 << 32)),
        ('truncate-shape-length',
         'shape_ok:bool = compare.eq(actual,wanted)',
         'low_actual:u32 = int.cast(actual) {"mode":"wrap"}\n'
         '  wide_actual:usize = int.cast(low_actual) {"mode":"wrap"}\n'
         '  shape_ok:bool = compare.eq(wide_actual,wanted)', dict(length=32 + (1 << 32))),
        ('write-before-shape-check',
         '  wanted:usize = const() {"value":32}',
         '  early_at:usize = const() {"value":0}\n'
         '  early_value:u64 = const() {"value":1}\n'
         '  early_written:u32 = call(observation,early_at,early_value) {"function":"activation_start_write_word"}\n'
         '  wanted:usize = const() {"value":32}', dict(length=33)),
        ('omit-idt-count',
         'idt_counted:u32 = call(idt_observation,idt_count_at,idt_next) {"function":"activation_start_write_word"}',
         'idt_counted:u32 = const() {"value":0}', {}),
        ('reset-idt-count', 'idt_next:u64 = int.add.wrap(idt_count,idt_one)',
         'idt_next:u64 = const() {"value":1}', {}),
        ('increment-idt-count-twice', 'idt_one:u64 = const() {"value":1}',
         'idt_one:u64 = const() {"value":2}', {}),
        ('wrong-idt-count-offset', 'idt_count_at:usize = const() {"value":0}',
         'idt_count_at:usize = const() {"value":16}', {}),
        ('truncate-idt-count', 'idt_next:u64 = int.add.wrap(idt_count,idt_one)',
         'idt_low:u32 = int.cast(idt_count) {"mode":"wrap"}\n'
         '  idt_low_one:u32 = const() {"value":1}\n'
         '  idt_low_next:u32 = int.add.wrap(idt_low,idt_low_one)\n'
         '  idt_next:u64 = int.cast(idt_low_next) {"mode":"wrap"}', {}),
        ('late-idt-count',
         '  idt_counted:u32 = call(idt_observation,idt_count_at,idt_next) {"function":"activation_start_write_word"}\n'
         '  idt_status:u64 = call(idt_descriptor) {"function":"native_disk_init_idt_activate"}',
         '  idt_status:u64 = call(idt_descriptor) {"function":"native_disk_init_idt_activate"}\n'
         '  idt_counted:u32 = call(idt_observation,idt_count_at,idt_next) {"function":"activation_start_write_word"}', {}),
        ('clear-old-idt-status',
         '  idt_status:u64 = call(idt_descriptor) {"function":"native_disk_init_idt_activate"}',
         '  old_idt_at:usize = const() {"value":8}\n'
         '  old_idt_zero:u64 = const() {"value":0}\n'
         '  old_idt_cleared:u32 = call(idt_observation,old_idt_at,old_idt_zero) {"function":"activation_start_write_word"}\n'
         '  idt_status:u64 = call(idt_descriptor) {"function":"native_disk_init_idt_activate"}', {}),
        ('truncate-idtr-scalar',
         '  idt_status:u64 = call(idt_descriptor) {"function":"native_disk_init_idt_activate"}',
         '  idtr_low:u32 = int.cast(idt_descriptor) {"mode":"wrap"}\n'
         '  idtr_narrow:u64 = int.cast(idtr_low) {"mode":"wrap"}\n'
         '  idt_status:u64 = call(idtr_narrow) {"function":"native_disk_init_idt_activate"}', {}),
        ('truncate-idt-status',
         '  idt_status:u64 = call(idt_descriptor) {"function":"native_disk_init_idt_activate"}',
         '  full_idt_status:u64 = call(idt_descriptor) {"function":"native_disk_init_idt_activate"}\n'
         '  narrow_idt_status:u32 = int.cast(full_idt_status) {"mode":"wrap"}\n'
         '  idt_status:u64 = int.cast(narrow_idt_status) {"mode":"wrap"}', dict(idt_status=1 << 32)),
        ('omit-idt-status',
         'idt_stored:u32 = call(idt_observation,idt_status_at,idt_status) {"function":"activation_start_write_word"}',
         'idt_stored:u32 = const() {"value":0}', {}),
        ('wrong-idt-status-offset', 'idt_status_at:usize = const() {"value":8}',
         'idt_status_at:usize = const() {"value":24}', {}),
        ('truncate-idt-refusal-guard', 'idt_ok:bool = compare.eq(idt_status,idt_zero)',
         'guard_status:u32 = int.cast(idt_status) {"mode":"wrap"}\n'
         '  guard_zero:u32 = const() {"value":0}\n'
         '  idt_ok:bool = compare.eq(guard_status,guard_zero)', dict(idt_status=1 << 32)),
        ('fall-through-idt-refusal', 'idt_ok:bool = compare.eq(idt_status,idt_zero)',
         'idt_ok:bool = compare.eq(idt_zero,idt_zero)', dict(idt_status=(1 << 63) + 7)),
        ('refuse-idt-success', 'idt_ok:bool = compare.eq(idt_status,idt_zero)',
         'idt_ok:bool = compare.eq(idt_status,idt_one)', {}),
        ('reset-tss-before-idt',
         '  idt_status:u64 = call(idt_descriptor) {"function":"native_disk_init_idt_activate"}',
         '  early_tss_at:usize = const() {"value":16}\n'
         '  early_tss_zero:u64 = const() {"value":0}\n'
         '  early_tss_reset:u32 = call(idt_observation,early_tss_at,early_tss_zero) {"function":"activation_start_write_word"}\n'
         '  idt_status:u64 = call(idt_descriptor) {"function":"native_disk_init_idt_activate"}', dict(idt_status=1 << 32)),
        ('omit-tss-count',
         'tss_counted:u32 = call(tss_observation,tss_count_at,tss_next) {"function":"activation_start_write_word"}',
         'tss_counted:u32 = const() {"value":0}', {}),
        ('reset-tss-count', 'tss_next:u64 = int.add.wrap(tss_count,tss_one)',
         'tss_next:u64 = const() {"value":1}', {}),
        ('increment-tss-count-twice', 'tss_one:u64 = const() {"value":1}',
         'tss_one:u64 = const() {"value":2}', {}),
        ('wrong-tss-count-offset', 'tss_count_at:usize = const() {"value":16}',
         'tss_count_at:usize = const() {"value":0}', {}),
        ('truncate-tss-count', 'tss_next:u64 = int.add.wrap(tss_count,tss_one)',
         'tss_low:u32 = int.cast(tss_count) {"mode":"wrap"}\n'
         '  tss_low_one:u32 = const() {"value":1}\n'
         '  tss_low_next:u32 = int.add.wrap(tss_low,tss_low_one)\n'
         '  tss_next:u64 = int.cast(tss_low_next) {"mode":"wrap"}', {}),
        ('late-tss-count',
         '  tss_counted:u32 = call(tss_observation,tss_count_at,tss_next) {"function":"activation_start_write_word"}\n'
         '  tss_status:u64 = call(tss_selector) {"function":"native_disk_init_tss_activate"}',
         '  tss_status:u64 = call(tss_selector) {"function":"native_disk_init_tss_activate"}\n'
         '  tss_counted:u32 = call(tss_observation,tss_count_at,tss_next) {"function":"activation_start_write_word"}', {}),
        ('clear-old-tss-status',
         '  tss_status:u64 = call(tss_selector) {"function":"native_disk_init_tss_activate"}',
         '  old_tss_at:usize = const() {"value":24}\n'
         '  old_tss_zero:u64 = const() {"value":0}\n'
         '  old_tss_cleared:u32 = call(tss_observation,old_tss_at,old_tss_zero) {"function":"activation_start_write_word"}\n'
         '  tss_status:u64 = call(tss_selector) {"function":"native_disk_init_tss_activate"}', {}),
        ('truncate-selector-to-u8',
         '  tss_status:u64 = call(tss_selector) {"function":"native_disk_init_tss_activate"}',
         '  selector_byte:u8 = int.cast(tss_selector) {"mode":"wrap"}\n'
         '  selector_narrow:u16 = int.cast(selector_byte) {"mode":"wrap"}\n'
         '  tss_status:u64 = call(selector_narrow) {"function":"native_disk_init_tss_activate"}', {}),
        ('truncate-tss-status',
         '  tss_status:u64 = call(tss_selector) {"function":"native_disk_init_tss_activate"}',
         '  full_tss_status:u64 = call(tss_selector) {"function":"native_disk_init_tss_activate"}\n'
         '  narrow_tss_status:u32 = int.cast(full_tss_status) {"mode":"wrap"}\n'
         '  tss_status:u64 = int.cast(narrow_tss_status) {"mode":"wrap"}', {}),
        ('omit-tss-status',
         'tss_stored:u32 = call(tss_observation,tss_status_at,tss_status) {"function":"activation_start_write_word"}',
         'tss_stored:u32 = const() {"value":0}', {}),
        ('wrong-tss-status-offset', 'tss_status_at:usize = const() {"value":24}',
         'tss_status_at:usize = const() {"value":8}', {}),
        ('wrong-idt-refusal-return', '  ret(refused_status)',
         '  discarded_idt:u64 = const() {"value":0}\n  ret(discarded_idt)', dict(idt_status=1 << 32)),
        ('truncate-tss-return', '  ret(tss_status)',
         '  returned_low:u32 = int.cast(tss_status) {"mode":"wrap"}\n'
         '  returned_narrow:u64 = int.cast(returned_low) {"mode":"wrap"}\n'
         '  ret(returned_narrow)', {}),
        ('wrong-success-return', '  ret(tss_status)',
         '  wrong_success:u64 = const() {"value":1}\n  ret(wrong_success)', dict(tss_status=0)),
        ('wrong-shape-return', 'shape_error:u64 = const() {"value":18446744073709551594}',
         'shape_error:u64 = const() {"value":0}', dict(length=33)),
    ]


def control_case(name, changes):
    row = dict(name=name,
        before=struct.pack('<4Q', (1 << 32) + 3, (1 << 63) + 31,
                           (1 << 63) + 7, (1 << 32) + 0x1234),
        length=32, idtr=0xfedcba9876543210, selector=0xbeef,
        idt_status=0, tss_status=(1 << 63) + (1 << 32) + 7)
    row.update(changes)
    return row


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--native-report', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args(); args.native_report = args.native_report.resolve()
    output = args.output.resolve(); output.mkdir(parents=True, exist_ok=False)
    report = dict(schema='heptakernel.disk-init-activation-start-host.v1', status='FAIL',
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
        report['controlled_import_kind'] = 'host-only C observation; original IDT/TSS bodies absent'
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
                case['idtr'], case['selector'], case['idt_status'], case['tss_status'])
            expected_events = expected_observations(events)
            observer.configure(root.pointer, case['idt_status'], case['tss_status'])
            before_guarded = root.owner.raw
            attempt = dict(name=case['name'], input=serial_case(case),
                           compiled_control=expect_difference)
            journal(dict(attempt, stage='before_call'))
            actual = int(call(root.pointer, case['length'], case['idtr'], case['selector']))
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
                complete_root_bytes_compared=32, guard_bytes_compared=64))
        for case in activation_cases():
            report['attempted_guarded_calls'] += 1
            execute(case)
        assert len(report['cases']) == report['attempted_guarded_calls'] == 926
        assert sum(row['controlled_terminal_calls'] for row in report['cases']) == 1400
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
        assert report['attempted_control_calls'] == report['compiled_control_calls'] == len(controls()) == 34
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
        report.update(status='PASS', actual_coordinator_calls=932,
            guarded_original_calls=926, protected_bad_shape_calls=6,
            valid_controlled_cases=920, guarded_shape_refusals=6,
            idt_success_then_tss_cases=480, idt_refusal_cases=440,
            both_terminals_success_cases=40, tss_refusal_cases=440,
            controlled_terminal_calls=1400, compiled_normal_return_controls=34,
            compiled_control_terminal_calls=replay['compiled_control_terminal_calls'],
            total_native_coordinator_calls=966,
            complete_root_bytes_per_guarded_call=32, guard_bytes_per_guarded_call=64,
            complete_root_bytes_compared=32*926, guard_bytes_compared=64*926,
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


if __name__ == '__main__':
    main()
