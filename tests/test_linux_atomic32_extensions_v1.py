#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify derived and conditional atomic32 interfaces against original Linux C."""
from __future__ import annotations
import argparse
import base64
from collections import Counter
import ctypes as C
import functools
import hashlib
import importlib.util
import json
import mmap
import os
from pathlib import Path
import resource
import shutil
import signal
import struct
import subprocess
import sys
import traceback

if sys.flags.optimize or not __debug__:
    raise SystemExit('Native atomic32 extension qualification requires assertions')
sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tests'))
import test_linux_atomic32_core_v1 as core

SCHEMA = 'heptakernel.linux-atomic32-extensions-native.v1'
REVISION = 'r2'
WORD, WIRE = (1 << 32) - 1, (1 << 64) - 1
PUBLIC = tuple('f' + str(i) for i in range(6))
TRANSPORT = ROOT / 'tests/linux_atomic32_extensions_native_transport_v1.c'
identity, checked, save, freeze = core.identity, core.checked, core.save, core.freeze


@functools.lru_cache(maxsize=2)
def load_plan(kind):
    path = ROOT / ('tests/linux_atomic32_' + kind + '_v1/plan.py')
    spec = importlib.util.spec_from_file_location('atomic32_' + kind + '_plan', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module, module.plan(), path


def abi_path(kind):
    return ROOT / ('compatibility/linux-atomic32-' + kind + '-v1-abi.json')


def plan_admission(kind):
    """Bind the exact finite plan to its existing ABI source and expansion pins."""
    _, plan, path = load_plan(kind)
    abi = core.read(abi_path(kind))
    source = identity(path)
    raw = (json.dumps(plan, sort_keys=True, separators=(',', ':')) + '\n').encode()
    expanded = dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())
    if kind == 'derived':
        pin = abi['finite_plan']
        assert str(path.relative_to(ROOT)) == pin['path']
        assert core.same_payload(source, pin['source_identity'])
        assert core.same_payload(expanded, pin['expanded_plan'])
    else:
        pin = abi['validation_plan']
        assert str(path.relative_to(ROOT)) == pin['path']
        assert core.same_payload(source, pin)
    return dict(abi=identity(abi_path(kind)), source=source, expanded_plan=expanded,
                expanded_plan_abi_pinned=kind == 'derived')


def admit(kind, report_path, compiler_dir):
    """Preserve complete existing build/provider admission and allow control source."""
    report_path = Path(report_path).resolve(strict=True)
    result = core.read(report_path)
    assert result['schema'] == 'heptakernel.linux-atomic32-' + kind + '-build.v1'
    assert result['status'] == 'PASS' and result['hia_compiler_invocations'] == 2
    assert result['native_subject_calls'] == result['guest_executions'] == 0
    assert result['profile'] == core.PROFILE and result['public_exports'] == list(PUBLIC)
    sites = 6 if kind == 'derived' else 8
    assert result['locked_cmpxchg_sites'] == result['cas_return_normalization_sites'] == sites
    assert result['locked_cmpxchg_operand_bits'] == 32
    labels = ['compile-0', 'compile-1', 'undefined', 'object-disassembly', 'link',
              'library-exports', 'library-text']
    assert [row['label'] for row in result['commands']] == labels
    leaves = [result[name] for name in ('library', 'object', 'library_text', 'compiler_stdin')]
    for command in result['commands']:
        assert command['started'] is True and command['exit_code'] == 0 and command['timed_out'] is False
        leaves.extend(command[name] for name in ('stdout', 'stderr'))
    assert set(result['provider_inputs']) == set(result['provider_file_inventory'])
    pairs = [result[name] for name in ('source_input', 'builder_input', 'original_validator',
                                       'qualification_report', 'evidence_index')]
    pairs.extend(result['provider_inputs'].values())
    for pair in pairs:
        assert core.same_payload(pair['original'], pair['retained'])
        leaves.append(pair['retained'])
    assert result['source'] == result['source_input']['original']
    for row in (result['compiler_stdin'], result['source_input']['retained']):
        assert core.same_payload(row, result['source'])
    for command in result['commands'][:2]:
        assert command['environment'] == {'PATH': ''} and command['stdin'] == result['compiler_stdin']
        assert core.same_payload(command['stdout'], result['object'])
        assert checked(command['stderr']).read_bytes() == b''
    for row in leaves:
        assert checked(row).is_relative_to(report_path.parent)
    current = core.provider_admission(compiler_dir)
    assert current == result['compiler_admission'] == result['compiler_qualification']
    assert core.provider_admission(report_path.parent / 'inputs/compiler-provider') == current
    assert result['retained_provider_admission_equal'] is True
    assert Path(result['compiler_directory']).is_absolute()
    assert Path(result['compiler_directory']).resolve(strict=True) == Path(compiler_dir).resolve(strict=True)
    assert result['compiler']['path'] == str(Path(result['compiler_directory']) / 'compiler')
    assert core.same_payload(result['compiler'], current['compiler'])
    checked(result['compiler'])
    assert core.same_payload(identity(core.PROVIDER), result['original_validator']['retained'])
    assert identity(core.PROVIDER_READER)['sha256'] == core.PROVIDER_READER_SHA256
    assert result['qualification_report'] == result['provider_inputs']['qualification.json']
    assert result['evidence_index'] == result['provider_inputs']['evidence-index.json']
    text, _, _ = core.elf_text(checked(result['library']), 'f0')
    assert text == checked(result['library_text']).read_bytes()
    for row in result['tools'].values():
        checked(row)
    return result


def encode(raw):
    return base64.b64encode(raw).decode('ascii')


def decode(value):
    return base64.b64decode(value, validate=True)


def expected(kind, case):
    module, _, _ = load_plan(kind)
    if kind == 'derived':
        return module.effect(case['operation'], case['initial'], case.get('mask_wire', 0))
    row = module.expected(case['operation'], case['initial'], case.get('addend', 0),
                          case.get('unless_value', 0))
    return row['return_value'], row['counter']


def initial_page(initial, offset):
    assert 0 <= initial <= WORD and 0 <= offset <= 4092
    raw = bytearray((index * 73 + 17) & 255 for index in range(4096))
    struct.pack_into('<I', raw, offset, initial)
    return bytes(raw)


def sequential_catalog(kind):
    plan = load_plan(kind)[1]
    result = [(row['name'], row, row.get('slot_offset_bytes', 4 * row.get('slot_word', 0)), 'sequential')
              for row in plan['sequential']]
    for op in range(6):
        initial = (1 << 31) if kind == 'conditional' and op in (3, 5) else WORD
        case = dict(name='page-boundary-' + str(op), operation=op, initial=initial,
                    mask_wire=0xdeadbeef80000001, addend=0xdeadbeef00000001,
                    unless_value=0x8000000000000000)
        for offset in (0, 4092):
            result.append((case['name'] + '-' + str(offset), case, offset, 'protected-boundary'))
    return result


def expected_catalog(kind):
    plan = load_plan(kind)[1]
    result = {}
    for name, case, offset, section in sequential_catalog(kind):
        for side in ('subject', 'reference'):
            result[section + '/' + name + '/' + side] = dict(case=case, offset=offset,
                side=side, section=section, planned_returns=1)
    for trial, case in enumerate(plan['parallel']):
        for side in ('subject', 'reference'):
            result['parallel/' + case['name'] + '/' + side] = dict(case=case,
                offset=4092 if trial % 2 else 4, side=side, section='parallel',
                planned_returns=8 * case.get('iterations', case.get('iterations_per_thread')))
    canonical = ROOT / ('src/linux_atomic32_' + kind + '_v1.hepta')
    for name, (_, case) in control_sources(kind, canonical, plan).items():
        result['control/' + name] = dict(case=case, offset=4, side='subject', section='control', planned_returns=1)
    return result


class Journal:
    def __init__(self, path):
        self.path = Path(path)
        self.stream = self.path.open('xb', buffering=0)
        self.sequence, self.previous = 0, None

    def emit(self, kind, **fields):
        row = dict(fields, kind=kind, sequence=self.sequence, previous_sha256=self.previous)
        raw = (json.dumps(row, sort_keys=True, separators=(',', ':')) + '\n').encode()
        view = memoryview(raw)
        while view:
            count = self.stream.write(view)
            assert count > 0
            view = view[count:]
        os.fsync(self.stream.fileno())
        self.sequence += 1
        self.previous = hashlib.sha256(raw).hexdigest()


class Page:
    """One complete shared RW page enclosed by actual inaccessible guard pages."""
    def __init__(self):
        assert mmap.PAGESIZE == 4096
        self.libc = C.CDLL(None, use_errno=True)
        self.libc.mmap.argtypes = [C.c_void_p, C.c_size_t, C.c_int, C.c_int, C.c_int, C.c_long]
        self.libc.mmap.restype = C.c_void_p
        self.libc.mprotect.argtypes = [C.c_void_p, C.c_size_t, C.c_int]
        self.libc.mprotect.restype = C.c_int
        self.libc.munmap.argtypes = [C.c_void_p, C.c_size_t]
        self.libc.munmap.restype = C.c_int
        self.base = self.libc.mmap(None, 12288, 0, mmap.MAP_SHARED | mmap.MAP_ANONYMOUS, -1, 0)
        assert self.base not in (None, C.c_void_p(-1).value)
        self.center = self.base + 4096
        assert self.libc.mprotect(self.center, 4096, 3) == 0
        self.mapping_before = self.mapping()

    def mapping(self):
        result = []
        for line in Path('/proc/self/maps').read_text().splitlines():
            words = line.split()
            left, right = [int(value, 16) for value in words[0].split('-')]
            if right > self.base and left < self.base + 12288:
                result.append(dict(start=max(left, self.base) - self.base,
                    end=min(right, self.base + 12288) - self.base, permissions=words[1]))
        for offset, access in ((0, '---'), (4096, 'rw-'), (8192, '---')):
            spans = [row for row in result if row['start'] <= offset and row['end'] >= offset + 4096]
            assert len(spans) == 1 and spans[0]['permissions'][:3] == access
        return result

    def reset(self, initial, offset):
        raw = initial_page(initial, offset)
        C.memmove(self.center, raw, 4096)
        return self.snapshot()

    def snapshot(self):
        return C.string_at(self.center, 4096)

    def close(self):
        assert self.mapping() == self.mapping_before
        assert self.libc.munmap(self.base, 12288) == 0


class Request(C.Structure):
    _fields_ = [(name, C.c_uint64) for name in
                ('function', 'operation', 'slot', 'operand', 'excluded', 'mode', 'iterations')]


def parent_death(parent):
    libc = C.CDLL(None, use_errno=True)
    libc.prctl.argtypes = [C.c_int, C.c_ulong, C.c_ulong, C.c_ulong, C.c_ulong]
    libc.prctl.restype = C.c_int
    assert libc.prctl(1, signal.SIGKILL, 0, 0, 0) == 0
    if os.getppid() != parent:
        os._exit(125)


def functions(library, kind, prefix=''):
    result = []
    for index in range(6):
        fn = getattr(library, prefix + 'f' + str(index))
        arity = (1 if index < 4 else 2) if kind == 'derived' else (3 if index < 2 else 1)
        fn.argtypes, fn.restype = [C.c_uint64] * arity, C.c_uint64
        result.append(fn)
    return result


def invoke(fn, kind, case, address):
    op = case['operation']
    if kind == 'derived':
        return int(fn(address) if op < 4 else fn(case.get('mask_wire', 0), address))
    return int(fn(address, case.get('addend', 0), case.get('unless_value', 0)) if op < 2 else fn(address))


def wanted_page(before, offset, counter):
    assert len(before) == 4096 and 0 <= offset <= 4092
    result = bytearray(before)
    struct.pack_into('<I', result, offset, counter)
    return bytes(result)


def parallel_check(kind, case, values, counts, before, after, offset):
    assert len(values) == len(counts) == 8
    iterations = case.get('iterations', case.get('iterations_per_thread'))
    assert counts == [iterations] * 8
    assert all(len(row) == iterations and all(0 <= value <= WORD for value in row) for row in values)
    flat = [value for row in values for value in row]
    module, _, _ = load_plan(kind)
    op, initial = case['operation'], case['initial']
    serial_order = []
    if kind == 'derived':
        final = case['expected_counter']
        if op < 4:
            indexes = [[((value - initial) if op in (0, 2) else (initial - value)) & WORD
                        for value in row] for row in values]
            first = 1 if op < 2 else 0
            assert sorted(i for row in indexes for i in row) == list(range(first, first + len(flat)))
            assert all(all(a < b for a, b in zip(row, row[1:])) for row in indexes)
        elif op == 4:
            assert flat == [0] * len(flat)
        elif case['mode'] == 'distinct-bits':
            remaining = {(thread, step): value for thread, row in enumerate(values) for step, value in enumerate(row)}
            cursor, next_step = initial, [0] * 8
            while remaining:
                matching = [key for key, value in remaining.items() if value == cursor]
                assert len(matching) == 1, ('No unique serial old-value predecessor', cursor, matching)
                thread, step = matching[0]
                assert step == next_step[thread]
                mask = 1 << (thread * 4 + step)
                assert cursor & mask
                cursor &= WORD ^ mask
                serial_order.append(dict(thread=thread, step=step, mask=mask, counter=cursor))
                next_step[thread] += 1
                del remaining[(thread, step)]
            assert cursor == final == 0
        else:
            assert Counter(flat) == Counter([initial] + [final] * (len(flat) - 1))
    else:
        cursor, serial = initial, []
        for _ in range(len(flat)):
            result = module.expected(op, cursor, case.get('addend', 0), case.get('unless_value', 0))
            serial.append(result['return_value'])
            cursor = result['counter']
        final = case['expected_final_counter']
        assert cursor == final and sorted(serial) == case['expected_return_multiset']
        assert Counter(flat) == Counter(serial)
        groups = []
        for value in serial:
            if not groups or groups[-1] != value:
                assert value not in groups
                groups.append(value)
        ranks = {value: index for index, value in enumerate(groups)}
        for row in values:
            positions = [ranks[value] for value in row]
            assert all(a <= b for a, b in zip(positions, positions[1:]))
    assert after == wanted_page(before, offset, final)
    return dict(final_counter=final, return_multiset_checked=True,
        per_thread_order_checked=True, distinct_bit_serial_chain=serial_order)


def worker(config_path):
    config = core.read(config_path)
    parent_death(config['parent_pid'])
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    output, kind = Path(config['output']), config['component']
    journal = Journal(output / 'observations.jsonl')
    _, plan, _ = load_plan(kind)
    sealed, loaded, owned = [], [], []
    terminal = dict(status='FAIL', native_call_counts_known=False)
    try:
        for row in config['immutable_inputs']:
            checked(row)
        assert config['plan_admission'] == plan_admission(kind)
        subject_path, reference_path = checked(config['subject']), checked(config['reference'])
        libraries, calls = {}, {}
        for name, path, symbol in [('subject', subject_path, 'f0'), ('reference', reference_path, 'oracle_f0')]:
            fd, raw, seal = core.sealed_image(path, kind + '-' + name)
            sealed.append((fd, raw, seal))
            library = C.CDLL('/proc/self/fd/' + str(fd), mode=os.RTLD_LOCAL | os.RTLD_NOW)
            libraries[name] = library
            calls[name] = functions(library, kind, '' if name == 'subject' else 'oracle_')
            loaded.append(core.loaded_text(library, path, symbol, output / (name + '-loaded-before.text'), seal))
            for index, fn in enumerate(calls[name]):
                expected_symbol = ('' if name == 'subject' else 'oracle_') + 'f' + str(index)
                _, _, virtual = core.elf_text(path, expected_symbol)
                assert C.cast(fn, C.c_void_p).value == loaded[-1]['load_bias'] + virtual
        transport = libraries['reference'].transport_extensions_parallel
        transport.argtypes = [C.POINTER(Request), C.POINTER(C.c_uint64), C.c_uint64, C.POINTER(C.c_uint64)]
        transport.restype = C.c_int
        pages = {name: Page() for name in calls}
        owned.extend(pages.values())
        journal.emit('header', schema=SCHEMA, revision=REVISION, component=kind, plan=plan,
            plan_admission=config['plan_admission'],
            page_size=4096, guards={name: page.mapping_before for name, page in pages.items()},
            sealed_images=[row[2] for row in sealed], loaded_text_before=loaded,
            functions={name: [C.cast(fn, C.c_void_p).value for fn in fns] for name, fns in calls.items()})
        cases = sequential_catalog(kind)
        returned = Counter()
        for name, case, offset, section in cases:
            expected_return, expected_counter = expected(kind, case)
            pair = []
            for side in ('subject', 'reference'):
                page = pages[side]
                before = page.reset(case['initial'], offset)
                key = section + '/' + name + '/' + side
                journal.emit('attempted', key=key, side=side, section=section, case=case,
                    offset=offset, address=page.center + offset, before=encode(before), planned_returns=1)
                result = invoke(calls[side][case['operation']], kind, case, page.center + offset)
                journal.emit('returned', key=key, returned_u64=result)
                returned[side] += 1
                after = page.snapshot()
                match = result == expected_return and after == wanted_page(before, offset, expected_counter)
                journal.emit('observed', key=key, after=encode(after), semantic_match=match)
                assert match, (name, side, result, expected_return)
                pair.append((result, after))
            assert pair[0] == pair[1]
        for trial, case in enumerate(plan['parallel']):
            iterations = case.get('iterations', case.get('iterations_per_thread'))
            count = 8 * iterations
            for side in ('subject', 'reference'):
                page = pages[side]
                offset = 4092 if trial % 2 else 4
                before = page.reset(case['initial'], offset)
                live_path = output / ('parallel-' + str(trial) + '-' + side + '.bin')
                with live_path.open('x+b') as stream:
                    stream.truncate(8 * (count + 8))
                    live = mmap.mmap(stream.fileno(), 0, flags=mmap.MAP_SHARED, prot=mmap.PROT_READ | mmap.PROT_WRITE)
                values = (C.c_uint64 * count).from_buffer(live, 0)
                counts = (C.c_uint64 * 8).from_buffer(live, 8 * count)
                request = Request(C.cast(calls[side][case['operation']], C.c_void_p).value,
                    case['operation'], page.center + offset, case.get('mask_wire', case.get('addend', 0)),
                    case.get('unless_value', 0), int(case.get('mode') == 'distinct-bits'), iterations)
                key = 'parallel/' + case['name'] + '/' + side
                journal.emit('attempted', key=key, side=side, section='parallel', case=case,
                    offset=offset, before=encode(before), planned_returns=count, live_returns_file=str(live_path),
                    address=page.center + offset)
                code = int(transport(C.byref(request), values, count, counts))
                thread_counts = list(counts)
                all_values = list(values)
                thread_values = [all_values[index * iterations:(index + 1) * iterations] for index in range(8)]
                live.flush()
                journal.emit('parallel_returned', key=key, transport_code=code,
                    thread_counts=thread_counts, thread_returns=thread_values, live_returns=identity(live_path))
                returned[side] += sum(thread_counts)
                after = page.snapshot()
                proof = parallel_check(kind, case, thread_values, thread_counts, before, after, offset)
                journal.emit('observed', key=key, after=encode(after), semantic_match=code == 0, parallel_proof=proof)
                assert code == 0
                del values, counts
                live.close()
        for control in config['controls']:
            fd, raw, seal = core.sealed_image(checked(control['library']), control['name'])
            sealed.append((fd, raw, seal))
            library = C.CDLL('/proc/self/fd/' + str(fd), mode=os.RTLD_LOCAL | os.RTLD_NOW)
            before_text = core.loaded_text(library, checked(control['library']), 'f0',
                output / (control['name'] + '-before.text'), seal)
            case = control['case']
            fns = functions(library, kind)
            expected_return, expected_counter = expected(kind, case)
            page = pages['subject']
            before = page.reset(case['initial'], 4)
            key = 'control/' + control['name']
            journal.emit('attempted', key=key, side='subject', section='control', case=case,
                offset=4, before=encode(before), planned_returns=1, control_name=control['name'])
            result = invoke(fns[case['operation']], kind, case, page.center + 4)
            journal.emit('returned', key=key, returned_u64=result)
            returned['subject'] += 1
            after = page.snapshot()
            match = result == expected_return and after == wanted_page(before, 4, expected_counter)
            journal.emit('observed', key=key, after=encode(after), semantic_match=match)
            assert not match, control['name']
            after_text = core.loaded_text(library, checked(control['library']), 'f0',
                output / (control['name'] + '-after.text'), seal)
            assert after_text['file_text_sha256'] == before_text['file_text_sha256']
            journal.emit('control_images', name=control['name'], library=control['library'],
                sealed_image=seal, before=before_text, after=after_text)
        traps = []
        for op in range(6):
            for alignment in (1, 2, 3):
                page = pages['subject']
                before = page.reset(WORD, 4)
                case = dict(operation=op, initial=WORD, mask_wire=1, addend=1, unless_value=0)
                key = 'misalignment/' + str(op) + '/' + str(alignment)
                journal.emit('trap_attempted', key=key, operation=op, misalignment=alignment,
                    before=encode(before), original_c_called=False)
                parent = os.getpid()
                child = os.fork()
                if child == 0:
                    parent_death(parent)
                    signal.signal(signal.SIGILL, signal.SIG_DFL)
                    invoke(calls['subject'][op], kind, case, page.center + 4 + alignment)
                    os._exit(124)
                _, status = os.waitpid(child, 0)
                after = page.snapshot()
                journal.emit('trap_observed', key=key, wait_status=status, after=encode(after),
                    normal_return_observed=False)
                assert os.WIFSIGNALED(status) and os.WTERMSIG(status) == signal.SIGILL and after == before
                traps.append(key)
        post = []
        for index, (side, library) in enumerate(libraries.items()):
            path = subject_path if side == 'subject' else reference_path
            post.append(core.loaded_text(library, path, 'f0' if side == 'subject' else 'oracle_f0',
                output / (side + '-loaded-after.text'), sealed[index][2]))
            assert post[-1]['file_text_sha256'] == loaded[index]['file_text_sha256']
        for page in owned:
            assert page.mapping() == page.mapping_before
        for row in config['immutable_inputs']:
            checked(row)
        terminal = dict(status='PASS', native_call_counts_known=True, returned_calls=dict(returned),
            misaligned_SIGILL_observations=len(traps), misaligned_normal_returns=0,
            eight_native_pthreads=True, python_callbacks_in_threads=False,
            full_pages_and_guards_checked=True, loaded_text_after=post,
            guards_after={name: page.mapping() for name, page in pages.items()},
            guest_executions=0, default_runtime_adopted=False, full_linux_acceptance='HOLD')
        journal.emit('terminal', **terminal)
    except BaseException as error:
        terminal.update(status='FAIL', native_call_counts_known=False,
                        error=repr(error), traceback=traceback.format_exc())
        journal.emit('worker_failure', **terminal)
    finally:
        journal.stream.close()
        save(output / 'worker-result.json', terminal)
        for page in owned:
            page.close()
        for fd, _, _ in sealed:
            os.close(fd)
    return 0 if terminal['status'] == 'PASS' else 1


def reconcile(journal_path, kind):
    """Saved-data semantic replay, with no library load or subject call."""
    before_id = identity(journal_path)
    pending, traps, returned_counts, observed_counts = {}, {}, Counter(), Counter()
    catalog = expected_catalog(kind)
    control_images = set()
    sequence, previous, terminal = 0, None, None
    header_count, worker_failure = 0, False
    with Path(journal_path).open('rb') as stream:
        for raw in stream:
            assert raw.endswith(b'\n')
            event = json.loads(raw)
            assert event['sequence'] == sequence and event['previous_sha256'] == previous
            tag = event['kind']
            assert terminal is None, 'Successful terminal must be the final record'
            if sequence == 0:
                assert tag == 'header', 'The unique header must be the first record'
            if tag == 'header':
                header_count += 1
                assert sequence == 0 and event['schema'] == SCHEMA and event['component'] == kind
                assert header_count == 1 and event['revision'] == REVISION
                assert event['plan'] == load_plan(kind)[1]
                assert event['plan_admission'] == plan_admission(kind)
            elif tag == 'attempted':
                key = event['key']
                assert key not in pending and key in catalog
                assert {name: event[name] for name in catalog[key]} == catalog[key]
                assert decode(event['before']) == initial_page(event['case']['initial'], event['offset'])
                pending[key] = dict(event, returned=None, observed=False)
            elif tag in ('returned', 'parallel_returned'):
                row = pending[event['key']]
                assert row['returned'] is None
                assert (tag == 'parallel_returned') == (row['section'] == 'parallel')
                row['returned'] = event
                count = 1 if tag == 'returned' else sum(event['thread_counts'])
                returned_counts[row['side']] += count
            elif tag == 'observed':
                row = pending[event['key']]
                assert row['returned'] is not None and not row['observed']
                before, after = decode(row['before']), decode(event['after'])
                assert len(before) == len(after) == 4096
                result = row['returned']
                if row['section'] == 'parallel':
                    assert result['transport_code'] == 0
                    checked(result['live_returns'])
                    raw_returns = checked(result['live_returns']).read_bytes()
                    flattened = [value for values in result['thread_returns'] for value in values]
                    assert raw_returns == struct.pack('<' + str(len(flattened) + 8) + 'Q',
                                                     *flattened, *result['thread_counts'])
                    proof = parallel_check(kind, row['case'], result['thread_returns'], result['thread_counts'],
                                           before, after, row['offset'])
                    assert proof == event['parallel_proof'] and event['semantic_match'] is True
                    count = sum(result['thread_counts'])
                else:
                    expected_return, expected_counter = expected(kind, row['case'])
                    matches = result['returned_u64'] == expected_return and after == wanted_page(before, row['offset'], expected_counter)
                    assert type(result['returned_u64']) is int and 0 <= result['returned_u64'] <= WIRE
                    assert event['semantic_match'] == matches == (row['section'] != 'control')
                    count = 1
                row['observed'] = True
                observed_counts[row['side']] += count
            elif tag == 'trap_attempted':
                assert event['key'] not in traps and event['original_c_called'] is False
                assert event['operation'] in range(6) and event['misalignment'] in (1, 2, 3)
                assert event['key'] == 'misalignment/' + str(event['operation']) + '/' + str(event['misalignment'])
                assert decode(event['before']) == initial_page(WORD, 4)
                traps[event['key']] = event
            elif tag == 'trap_observed':
                first = traps[event['key']]
                assert 'observation' not in first
                assert os.WIFSIGNALED(event['wait_status']) and os.WTERMSIG(event['wait_status']) == signal.SIGILL
                assert decode(first['before']) == decode(event['after']) and event['normal_return_observed'] is False
                first['observation'] = event
            elif tag == 'control_images':
                assert 'control/' + event['name'] in catalog and event['name'] not in control_images
                text, _, _ = core.elf_text(checked(event['library']), 'f0')
                for phase in ('before', 'after'):
                    observed = event[phase]
                    assert checked(observed['loaded_text']).read_bytes() == text
                    assert observed['file_text_sha256'] == hashlib.sha256(text).hexdigest()
                assert event['sealed_image']['sha256'] == event['library']['sha256']
                control_images.add(event['name'])
            elif tag == 'terminal':
                assert not worker_failure, 'A failed worker cannot later report complete PASS'
                assert event['status'] == 'PASS' and event['native_call_counts_known'] is True
                terminal = event
            elif tag == 'worker_failure':
                assert event['status'] == 'FAIL'
                worker_failure = True
            else:
                raise AssertionError(('Unknown journal record', tag))
            sequence += 1
            previous = hashlib.sha256(raw).hexdigest()
    assert identity(journal_path) == before_id
    assert header_count == 1, 'Exactly one journal header is required'
    unknown = [key for key, row in pending.items() if row['returned'] is None or not row['observed']]
    complete = terminal is not None and not worker_failure and not unknown and all('observation' in row for row in traps.values())
    if complete:
        assert set(pending) == set(catalog)
        assert control_images == {key.removeprefix('control/') for key in catalog if key.startswith('control/')}
        assert terminal['returned_calls'] == dict(returned_counts) == dict(observed_counts)
        assert len(traps) == terminal['misaligned_SIGILL_observations'] == 18
    return dict(status='PASS' if complete else 'INCOMPLETE', journal=before_id,
        returned_calls_lower_bound=dict(returned_counts), complete_observations_lower_bound=dict(observed_counts),
        native_call_counts_known=complete, unknown_outcomes=unknown,
        successful_worker_terminal_observed=terminal is not None,
        worker_failure_observed=worker_failure,
        misaligned_SIGILL_observations=sum('observation' in row for row in traps.values()),
        records=sequence, new_subject_calls=0, new_reference_calls=0, new_guest_executions=0)


def control_sources(kind, source, plan):
    raw = Path(source).read_text()
    def change(function, old, new):
        start = raw.index('fn ' + function + '(')
        end = raw.index('\nend\n', start) + len('\nend\n')
        body = raw[start:end]
        assert body.count(old) == 1 and old != new
        return (raw[:start] + body.replace(old, new) + raw[end:]).encode()
    cases = {row['name']: row for row in plan['sequential']}
    if kind == 'derived':
        return {
            'returns-old-instead-of-new': (change('f0', 'ret(result)', 'ret(previous)'), cases['priority-inc-new-result']),
            'leaks-upper32-return': (change('f1', 'ret(result)', 'ret(wide_result)'), cases['priority-dec-wrap-zero-extended']),
        }
    return {
        'compares-unmasked-exclusion': (change('f0', 'excluded:u64 = bit.and(unless_value,word_mask)',
            'excluded:u64 = bit.or(unless_value,unless_value)'), cases['priority-exclusion-high-bits']),
        'false-allowed-zero-addend': (change('f1', 'true_result:u64 = const() {"value":1}',
            'true_result:u64 = const() {"value":0}'), cases['priority-boolean-zero-addend']),
        'checks-old-sign-before-decrement': (change('f3', 'negative:bool = compare.ge(next,sign_bit)',
            'negative:bool = compare.ge(current,sign_bit)'), cases['priority-decrement-wrap-at-int-min']),
    }


def controller(args):
    kind, output = args.kind, args.output.resolve()
    assert not output.exists() and not output.is_relative_to(ROOT)
    output.mkdir(parents=True)
    report = dict(schema=SCHEMA, revision=REVISION, status='FAIL', component=kind, commands=[],
        native_call_counts_known=False, native_subject_calls=None, native_reference_calls=None,
        hia_control_compiler_invocations=0, c_compiler_invocations=0,
        guest_executions=0, default_runtime_adopted=False, full_linux_acceptance='HOLD')
    def snapshot():
        save(output / 'report.json', report)
    def run(label, argv, timeout=120, worker_run=False):
        row = dict(label=label, argv=list(map(str, argv)), started=False, exit_code=None, timed_out=False)
        report['commands'].append(row)
        snapshot()
        with (output / (label + '.stdout')).open('xb') as out, (output / (label + '.stderr')).open('xb') as err:
            process = subprocess.Popen(row['argv'], stdin=subprocess.DEVNULL, stdout=out, stderr=err, cwd=ROOT)
            row['started'] = True
            if label == 'compile-original-c':
                report['c_compiler_invocations'] += 1
            snapshot()
            try:
                row['exit_code'] = process.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                row['timed_out'] = True
                process.kill()
                row['exit_code'] = process.wait()
        for field in ('stdout', 'stderr'):
            row[field] = identity(output / (label + '.' + field))
        snapshot()
        if not worker_run:
            assert not row['timed_out'] and row['exit_code'] == 0, row
        return row
    snapshot()
    try:
        build_path = args.build_report.resolve(strict=True)
        compiler_dir = args.compiler_dir.resolve(strict=True)
        build = admit(kind, build_path, compiler_dir)
        report['build_report'] = identity(build_path)
        report['compiler_directory'] = str(compiler_dir)
        _, plan, plan_path = load_plan(kind)
        report['plan_admission'] = plan_admission(kind)
        abi = core.read(abi_path(kind))
        assert [row['symbol'] for row in abi['exports']] == list(PUBLIC)
        canonical = ROOT / ('src/linux_atomic32_' + kind + '_v1.hepta')
        assert identity(canonical)['sha256'] == abi['source_sha256'] == build['source']['sha256']
        inputs = output / 'inputs'
        inputs.mkdir()
        originals = [Path(__file__), Path(core.__file__), TRANSPORT, plan_path, abi_path(kind), canonical,
                     core.PROVIDER, core.PROVIDER_READER, build_path, checked(build['library'])]
        functions_path = ROOT / ('tests/linux_atomic32_' + kind + '_v1/original-functions.inc')
        originals.append(functions_path)
        assert identity(functions_path)['sha256'] == abi['reference']['extraction']['sha256']
        reference_files = (abi['reference']['files'] if kind == 'derived'
                           else [abi['reference']['full_fallback'], abi['reference']['architecture_header']])
        for row in reference_files:
            path = ROOT / row['retained_path']
            assert core.same_payload(identity(path), row)
            originals.append(path)
        report['frozen_inputs'] = [freeze(path, inputs / ('source-' + str(i) + '-' + path.name))
                                   for i, path in enumerate(originals)]
        immutable = [pair['original'] for pair in report['frozen_inputs']] + [pair['retained'] for pair in report['frozen_inputs']]
        reference_root = output / 'linux-reference'
        for name, (tree, digest) in core.HEADERS.items():
            path = ROOT / 'tests/linux_reference' / tree / name
            assert identity(path)['sha256'] == digest
            pair = freeze(path, reference_root / name)
            immutable.extend(pair.values())
        shim_root = output / 'host-transport'
        for name, body in core.SHIMS.items():
            path = shim_root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(body)
            immutable.append(identity(path))
        shutil.copyfile(functions_path, shim_root / 'selected-functions.inc')
        immutable.append(identity(shim_root / 'selected-functions.inc'))
        cc = Path(shutil.which('cc')).resolve(strict=True)
        immutable.append(identity(cc))
        reference = output / 'original-linux-reference.so'
        run('compile-original-c', [cc, '-std=gnu11', '-O2', '-fwrapv', '-fno-strict-aliasing',
            '-fPIC', '-fno-ipa-icf', '-shared', '-pthread', '-Wl,-z,noexecstack', '-Wl,-z,defs',
            '-Wall', '-Wextra', '-Werror', '-DHK_CONDITIONAL=' + str(int(kind == 'conditional')),
            '-I', shim_root, '-I', reference_root / 'arch/x86/include', '-I', reference_root / 'include',
            '-o', reference, TRANSPORT])
        immutable.append(identity(reference))
        control_dir = output / 'controls'
        control_dir.mkdir()
        controls = []
        for name, (raw, case) in control_sources(kind, canonical, plan).items():
            source = control_dir / (name + '.hepta')
            source.write_bytes(raw)
            build_out = control_dir / name
            run('build-control-' + name, [sys.executable, '-I', '-S', '-B',
                ROOT / ('tools/build_linux_atomic32_' + kind + '_v1.py'),
                '--compiler-dir', compiler_dir, '--source', source, '--output', build_out])
            qualified = admit(kind, build_out / 'report.json', compiler_dir)
            report['hia_control_compiler_invocations'] += qualified['hia_compiler_invocations']
            controls.append(dict(name=name, case=case, build_report=identity(build_out / 'report.json'),
                                 library=qualified['library'], source=identity(source)))
            immutable.extend((identity(source), qualified['library'], identity(build_out / 'report.json')))
        report['controls'] = controls
        report['immutable_inputs'] = immutable
        work = output / 'worker'
        work.mkdir()
        config = dict(component=kind, output=str(work), parent_pid=os.getpid(), subject=build['library'],
            reference=identity(reference), controls=controls, immutable_inputs=immutable,
            plan_admission=report['plan_admission'])
        save(output / 'worker-config.json', config)
        result = run('native-worker', [sys.executable, '-I', '-S', '-B', __file__,
                     '--worker', output / 'worker-config.json'], timeout=600, worker_run=True)
        ledger = reconcile(work / 'observations.jsonl', kind)
        report['accounting'] = ledger
        assert result['exit_code'] == 0 and not result['timed_out'] and ledger['status'] == 'PASS'
        terminal = core.read(work / 'worker-result.json')
        assert terminal['status'] == 'PASS' and terminal['returned_calls'] == ledger['returned_calls_lower_bound']
        assert admit(kind, build_path, compiler_dir) == build
        for control in controls:
            admit(kind, control['build_report']['path'], compiler_dir)
        for row in immutable:
            checked(row)
        report.update(status='PASS', native_call_counts_known=True,
            native_subject_calls=ledger['returned_calls_lower_bound']['subject'],
            native_reference_calls=ledger['returned_calls_lower_bound']['reference'],
            misaligned_SIGILL_observations=ledger['misaligned_SIGILL_observations'],
            sequential_pairs=len(plan['sequential']), boundary_pairs=12,
            parallel_trials=len(plan['parallel']), incorrect_controls_detected=len(controls),
            immutable_bindings_verified_after=True, original_C_misaligned_calls=0,
            eight_native_pthreads=True, full_4096_byte_pages_observed=True)
    except BaseException as error:
        report.update(status='FAIL', error=repr(error), traceback=traceback.format_exc())
        journal = output / 'worker/observations.jsonl'
        if journal.exists():
            try:
                report['accounting'] = reconcile(journal, kind)
            except BaseException as failure:
                report['accounting_error'] = repr(failure)
        report['native_call_counts_known'] = False
        report['native_subject_calls'] = report['native_reference_calls'] = None
        report['hia_control_compiler_invocations'] = None
    finally:
        snapshot()
    print(json.dumps({key: report.get(key) for key in ('status', 'component', 'native_subject_calls',
        'native_reference_calls', 'native_call_counts_known', 'misaligned_SIGILL_observations', 'error')}, sort_keys=True))
    return 0 if report['status'] == 'PASS' else 1


def replay(report_path, output):
    report_path, output = report_path.resolve(strict=True), output.resolve()
    assert not output.exists()
    original = identity(report_path)
    report = core.read(report_path)
    assert report['schema'] == SCHEMA and report['revision'] == REVISION and report['status'] == 'PASS'
    def audit(event, values):
        if event in ('ctypes.dlopen', 'ctypes.dlsym', 'ctypes.dlsym/handle', 'subprocess.Popen',
                     'os.fork', 'os.forkpty', 'os.exec', 'os.posix_spawn', 'os.system'):
            raise AssertionError(('Saved replay execution refused', event))
    sys.addaudithook(audit)
    for row in report['immutable_inputs']:
        checked(row)
    assert report['plan_admission'] == plan_admission(report['component'])
    build_path = checked(report['build_report'])
    admit(report['component'], build_path, report['compiler_directory'])
    for control in report['controls']:
        admit(report['component'], checked(control['build_report']), report['compiler_directory'])
    ledger = reconcile(report_path.parent / 'worker/observations.jsonl', report['component'])
    assert ledger == report['accounting'] and ledger['status'] == 'PASS'
    assert identity(report_path) == original
    result = dict(schema=SCHEMA + '.saved-replay', status='PASS', original_report=original,
        accounting=ledger, native_subject_calls=0, native_reference_calls=0,
        hia_compiler_invocations=0, c_compiler_invocations=0, guest_executions=0,
        subject_library_loads=0, default_runtime_adopted=False, full_linux_acceptance='HOLD')
    output.parent.mkdir(parents=True, exist_ok=True)
    save(output, result)
    print(json.dumps(dict(status='PASS', component=report['component'],
        replayed=ledger['returned_calls_lower_bound'], new_subject_calls=0), sort_keys=True))
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--kind', choices=('derived', 'conditional'))
    parser.add_argument('--build-report', type=Path)
    parser.add_argument('--compiler-dir', type=Path)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--worker', type=Path)
    parser.add_argument('--replay', type=Path)
    args = parser.parse_args()
    if args.worker:
        return worker(args.worker)
    if args.replay:
        assert args.output is not None
        return replay(args.replay, args.output)
    assert args.kind and args.build_report and args.compiler_dir and args.output
    return controller(args)


if __name__ == '__main__':
    raise SystemExit(main())
