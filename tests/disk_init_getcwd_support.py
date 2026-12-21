"""Offline fixed-root getcwd frame expectations and a seven-function source walk.

The oracle reuses the independent saved128 getcwd model and retained raw160
capture rules. The walker interprets canonical HIA bytes, never a Python syscall
model, compiler, external import or native function. Its logical arrays, typed
operations, finite budget and dynamic interval loans cover only this exercised
subset; they are not a HIA verifier, native memory protection or a formal proof.
"""
from __future__ import annotations

from collections import Counter
import hashlib
from pathlib import Path
import random
import re
import struct

import test_x86_vfs_getcwd as component
from disk_init_newfstatat_support import (
    ADAPTER_AT, CONTEXT_BYTES, FRAME_BYTES, FRAME_ORDER, MASK, PROCESS_AT,
    SAVED_AT, SAVED_ORDER, USER_BYTES, capture, words,
)
from vfs_getcwd_support import ByteRoot as ComponentByteRoot, GetcwdSourceWalk, require

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / 'src/x86_vfs_frame_bridge.hepta'
EXPORT = 'native_vfs_frame_bridge'
ROOT_BYTES = (FRAME_BYTES, USER_BYTES, CONTEXT_BYTES)
SEED = 0x4745544357444652
ORACLE_SHA256 = 'c12e08f331487825e091e724b2a65a7adfd3a33599affd3f72e27b256a458600'
BASE_SOURCE_SHA256 = '3b39c55491cd1e379b5bb16aa58b29da483040a6719bc625ab7cd672941b0d1c'
WIDTHS = {'u8': 8, 'u32': 32, 'u64': 64, 'usize': 64, 'bool': 1}
WALK_FUNCTIONS = (EXPORT, 'frame_bridge_adapter', 'read_req', 'read_frame',
                  'write_word', 'native_vfs_getcwd', 'getcwd_read_word')
ROUTE_BOUNDARIES = frozenset(('identity_one', 'identity_zero', 'exit_begin', 'metadata',
                              'path_stat_packet', 'getcwd', 'dispatch'))
SAMPLED_OFFSETS = (0, 1, 2, 7, 8, 15, 16, 17, 23, 24, 31, 32, 39, 40, 63, 64,
                   127, 128, 255, 256, 511, 512, 1023, 1024, 2047, 2048, 3071,
                   3072, 4093, 4094)
FRAME_HEADER = b'''hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf
exports(native_vfs_resident_bridge,native_vfs_frame_bridge)
import native_vfs_open_packet(readbuf,readbuf,mutbuf) -> (u32) effects(read,write,trap)
import native_vfs_user_stage_in(readbuf,mutbuf) -> (u32) effects(read,write,trap)
import native_linux_vfs_dispatch(mutbuf,mutbuf,mutbuf) -> (u64) effects(read,write,trap)
import native_vfs_user_stage_out(readbuf,mutbuf) -> (u32) effects(read,write,trap)
'''


def expected_frame_getcwd(frame, user, context, lengths=None):
    """Predict complete roots and u32 admission status; errno remains a u64 value."""
    before = tuple(map(bytes, (frame, user, context)))
    supplied = tuple(map(len, before)) if lengths is None else tuple(lengths)

    def refused(status, after, phase):
        return dict(status=status, after=after, phase=phase, component_invoked=False,
                    packet_published=False, cwd_published=False, value=None, signed_value=None)

    if supplied != ROOT_BYTES:
        return refused(1, before, 'shape')
    require(tuple(map(len, before)) == ROOT_BYTES, 'valid descriptors need complete logical roots')
    if any(before[2][PROCESS_AT:]):
        return refused(17, before, 'stopped-process')
    staged = bytearray(before[2])
    staged[ADAPTER_AT:PROCESS_AT] = bytes(16)
    status, saved = capture(before[0])
    if status:
        return refused(status, (before[0], before[1], bytes(staged)), 'capture')
    require(int.from_bytes(saved[:8], 'little') & 0xffffffff == 79,
            'helper scope is the low32 nr79 attachment')
    wanted = component.expected(saved, before[1])
    require(wanted.after[0] == saved, 'component oracle changed saved registers')
    staged[SAVED_AT:ADAPTER_AT] = saved
    staged[ADAPTER_AT:PROCESS_AT] = words(1, wanted.status)
    after_frame = before[0][:112] + words(wanted.status) + before[0][120:]
    return dict(status=0, after=(after_frame, wanted.after[1], bytes(staged)),
                phase=wanted.phase, component_invoked=True, packet_published=False,
                cwd_published=wanted.signed_status == 2, value=wanted.status,
                signed_value=wanted.signed_status, saved=saved)


def captured_frame(registers):
    """Supply an admitted raw160 without importing the native host harness."""
    rip, rsp, flags = 0x40000180, 0x40002f80, 0x202
    registers = dict(registers, rip=rip, rsp=rsp, flags=flags, cs=0x43, ss=0x3b,
                     rcx=rip, r11=flags)
    return (words(*(registers[name] for name in FRAME_ORDER)),
            words(*(registers[name] for name in SAVED_ORDER)))


def with_word(payload, offset, value):
    changed = bytearray(payload)
    struct.pack_into('<Q', changed, offset, value & MASK)
    return bytes(changed)


def _from_component(rng, captured, case):
    saved, user = case.before
    require(tuple(map(len, case.before)) == (128, USER_BYTES), 'component fixture shape')
    registers = dict(zip(SAVED_ORDER, struct.unpack('<16Q', saved)))
    frame, actual_saved = captured(registers)
    require(capture(frame) == (0, actual_saved), 'capture callback disagrees with retained capture')
    require(actual_saved[:8] == saved[:8] and actual_saved[24:40] == saved[24:40],
            'capture callback changed getcwd arguments')
    context = rng.randbytes(PROCESS_AT) + bytes(32)
    return dict(group=case.group, label=case.group + ':' + case.label,
                before=(bytes(frame), bytes(user), context), lengths=ROOT_BYTES,
                known_status=0, known_value=case.known_status & MASK,
                known_phase=case.known_phase)


def fixture(group='frame', label='default', *, rng=None, captured=None, context=None, **kwargs):
    rng = random.Random(SEED) if rng is None else rng
    captured = captured_frame if captured is None else captured
    case = _from_component(rng, captured, component.fixture(group, label, **kwargs))
    if context is not None:
        require(len(context) == CONTEXT_BYTES, 'fixture context extent')
        case['before'] = (*case['before'][:2], bytes(context))
    return case


def selected_component_cases(*, all_offsets=False):
    """Sample offsets by default; retain full capacity, pointer and low32 coverage.

    RCX, R11 and RSP must satisfy frame capture, so their arbitrary standalone
    ignored-register fixtures are replaced by capture geometry/flags fixtures.
    Other syscall numbers are tested as source route boundaries, not nr79 calls.
    """
    for case in component.cases():
        if case.group in ('unsupported-number-precedence', 'exact-root-shapes'):
            continue
        if case.group == 'all-output-offsets' and not all_offsets:
            if int(case.label) not in SAMPLED_OFFSETS:
                continue
        if case.group == 'ignored-registers' and int(case.label.split('-')[0]) in (104, 112, 120):
            continue
        yield case


def frame_cases(rng=None, captured=None, *, all_offsets=False):
    rng = random.Random(SEED) if rng is None else rng
    captured = captured_frame if captured is None else captured
    for case in selected_component_cases(all_offsets=all_offsets):
        yield _from_component(rng, captured, case)

    for number in (79, 0xffffffff0000004f):
        case = fixture('outer', str(number), number=number, rng=rng, captured=captured)
        frame, user, context = case['before']

        def refused(group, label, status, before=None, lengths=ROOT_BYTES):
            return dict(case, group=group, label=f'{group}:{number}-{label}',
                        before=case['before'] if before is None else before, lengths=lengths,
                        known_status=status, known_value=None,
                        known_phase={1: 'shape', 17: 'stopped-process'}.get(status, 'capture'))

        for root, sizes in enumerate(((0, 1, 159, 161), (0, 1, 2, 4095, 4097),
                                       (0, 1, 13536, 13680, 13711, 13713))):
            for size in sizes:
                lengths = list(ROOT_BYTES)
                lengths[root] = size
                yield refused('outer-shapes', f'{root}-{size}', 1, lengths=tuple(lengths))
            for size in (0, ROOT_BYTES[root] - 1, ROOT_BYTES[root] + 1):
                roots = list(case['before'])
                roots[root] = roots[root][:size].ljust(size, b'\xe7')
                yield refused('actual-root-shapes', f'{root}-{size}', 1,
                              tuple(roots), tuple(map(len, roots)))
        for offset, good in ((128, 0x43), (152, 0x3b)):
            for value in (0, 0x18, (1 << 32) | good, MASK):
                yield refused('capture-selectors', f'{offset}-{value}', 3,
                              (with_word(frame, offset, value), user, context))
        for offset in (120, 144):
            for value in (0, 1, 4095, 1 << 47, 1 << 63, MASK):
                yield refused('capture-geometry', f'{offset}-{value}', 4,
                              (with_word(frame, offset, value), user, context))
            for value in (4096, (1 << 47) - 1):
                admitted = with_word(frame, offset, value)
                if offset == 120:
                    admitted = with_word(admitted, 96, value)
                yield dict(case, group='capture-boundaries', label=f'boundary:{number}-{offset}-{value}',
                           before=(admitted, user, context))
        for bit in range(64):
            flags = 0x202 ^ (1 << bit)
            changed = with_word(with_word(frame, 136, flags), 32, flags)
            if flags & ~0x250fd7 or flags & 0x202 != 0x202:
                yield refused('capture-flag-bits', str(bit), 5, (changed, user, context))
            else:
                yield dict(case, group='capture-flag-bits', label=f'flags:{number}-{bit}',
                           before=(changed, user, context))
        for offset in (96, 32):
            for value in (0, 1, MASK):
                yield refused('capture-binding', f'{offset}-{value}', 6,
                              (with_word(frame, offset, value), user, context))
        for offset in range(PROCESS_AT, CONTEXT_BYTES):
            for value in (1, 128):
                stopped = context[:offset] + bytes([value]) + context[offset + 1:]
                yield refused('stopped-process', f'{offset}-{value}', 17, (frame, user, stopped))
        bad = with_word(with_word(with_word(frame, 120, 0), 136, 0), 96, 0)
        bad_selectors = with_word(bad, 128, 0)
        stopped = with_word(context, PROCESS_AT, 1)
        yield refused('outer-precedence', 'shape-before-stopped', 1,
                      (bad_selectors, user, stopped), (159, USER_BYTES, CONTEXT_BYTES))
        yield refused('outer-precedence', 'stopped-before-capture', 17, (bad_selectors, user, stopped))
        yield refused('outer-precedence', 'selectors-before-geometry', 3, (bad_selectors, user, context))
        yield refused('outer-precedence', 'geometry-before-flags', 4, (bad, user, context))
        yield refused('outer-precedence', 'flags-before-binding', 5,
                      (with_word(with_word(frame, 136, 0), 96, 0), user, context))
        bad_arguments = with_word(with_word(bad_selectors, 72, MASK), 80, 0)
        yield refused('outer-precedence', 'capture-before-component', 3, (bad_arguments, user, context))

    for fill in (0, 0xff, 0xa7):
        context = bytes([fill]) * PROCESS_AT + bytes(32)
        for size, output, value, phase in ((MASK, component.BASE + 4094, 2, 'publish'),
                                           (0, MASK, -34, 'size'), (MASK, MASK, -14, 'output')):
            yield fixture('opaque-context', f'{fill}-{phase}', rng=rng, captured=captured,
                          context=context, size=size, output=output,
                          known_status=value, known_phase=phase)

    context, user = rng.randbytes(PROCESS_AT) + bytes(32), component.DIRTY
    actions = ((0, 2, 2, 'publish'), (0, MASK, 2, 'publish'), (1, 0, -34, 'size'),
               (1 << 32, MASK, -14, 'output'), (4094, MASK, 2, 'publish'), (1, 2, 2, 'publish'))
    for index, (offset, size, value, phase) in enumerate(actions):
        case = fixture('retained-byte-state', str(index), rng=rng, captured=captured,
                       context=context, user=user, number=(index << 32) | 79,
                       output=component.BASE + offset, size=size, known_status=value, known_phase=phase)
        yield case
        wanted = expected_frame_getcwd(*case['before'], case['lengths'])
        _, user, context = wanted['after']


def _check_known(case, wanted):
    require((wanted['status'], wanted['value'], wanted['phase']) ==
            (case['known_status'], case['known_value'], case['known_phase']),
            f"fixture expectation differs: {case['label']}")


def _oracle_binding():
    path = Path(component.__file__).resolve()
    data = path.read_bytes()
    require(hashlib.sha256(data).hexdigest() == ORACLE_SHA256, 'independent getcwd oracle changed')
    return dict(path=str(path), bytes=len(data), sha256=ORACLE_SHA256,
                reused_python_component_semantics=True, native_outputs_not_used=True)


def _exercise(rng, captured, execute=None, *, all_offsets=False):
    binding = _oracle_binding()
    groups, statuses, values = Counter(), Counter(), Counter()
    requests = publications = complete_bytes = 0
    digest = hashlib.sha256()
    for case in frame_cases(rng, captured, all_offsets=all_offsets):
        wanted = expected_frame_getcwd(*case['before'], case['lengths'])
        _check_known(case, wanted)
        if execute is not None:
            actual = execute('getcwd-' + case['label'], *case['before'],
                             wanted['status'], wanted['after'], case['lengths'])
            require(actual == wanted['after'], f"complete frame roots differ: {case['label']}")
        groups[case['group']] += 1
        statuses[str(wanted['status'])] += 1
        requests += int(wanted['component_invoked'])
        publications += int(wanted['cwd_published'])
        complete_bytes += sum(map(len, wanted['after']))
        if wanted['value'] is not None:
            values[str(wanted['signed_value'])] += 1
        digest.update(case['label'].encode() + b'\0' + words(*case['lengths'], wanted['status']))
        for root in case['before'] + wanted['after']:
            digest.update(words(len(root)) + root)
    return dict(bridge_calls=sum(groups.values()), getcwd_requests=requests,
                cwd_publications=publications, errno_returns=requests - publications,
                outer_refusals=sum(groups.values()) - requests, groups=dict(groups),
                bridge_status_counts=dict(statuses), signed_getcwd_returns=dict(values),
                complete_root_bytes_compared=complete_bytes if execute is not None else 0,
                expected_complete_root_bytes=complete_bytes, component_oracle=binding,
                fixture_expected_root_sha256=digest.hexdigest(), all_output_offsets=all_offsets,
                original_context_prefix_and_process_record_retained=True,
                errno_still_publishes_saved_and_full64_adapter_result=True,
                full_raw_frame_except_rax_retained=True, packet_provider_calls=0,
                stage_in_calls=0, stage_out_calls=0)


def preview(rng=None, captured=None, *, all_offsets=False):
    """Pure fixture/oracle report; no executor, compiler, native call or guest."""
    return dict(_exercise(rng, captured, all_offsets=all_offsets), status='PASS',
                mode='offline-frame-oracle', native_calls=0, guest_boots=0,
                actual_syscalls=0, runtime_qualified=False)


def qualify_frame_getcwd(execute, rng, report, captured):
    """Use the existing host's complete-root/canary callback without loading code.

    execute(label, frame, user, context, status, expected_roots, lengths)
    returns the actual three complete root byte strings. The caller owns native
    loading, admission, source/runtime binding, canaries and trace persistence.
    """
    result = _exercise(rng, captured, execute)
    report['getcwd_calls'] = result['getcwd_requests']
    report['getcwd'] = result
    return result


class ByteRoot(ComponentByteRoot):
    """Guarded physical Python payload with separately declared root-view extent."""

    def __init__(self, name, payload, readonly=False):
        super().__init__(name, payload, readonly)
        self.loans = []

    def view(self, length=None):
        extent = self.length if length is None else length
        require(type(extent) is int and 0 <= extent < 1 << 64, 'invalid root usize extent')
        return ByteView(self, 0, extent, self.readonly)


class ByteView:
    """Dynamic interval loans: shared reads, exclusive writes and explicit end.

    Child reborrows may overlap ancestors; conflicting ancestor accesses are
    suspended until the child ends. Sibling read loans may overlap. Borrowed
    extents must fit both the parent and backing payload, even when a malformed
    top-level descriptor advertises a larger extent for a shape-only test.
    """

    def __init__(self, root, start, length, readonly, parent=None):
        self.root, self.start, self.length = root, start, length
        self.readonly, self.parent, self.active = readonly, parent, True

    def descends_from(self, view):
        current = self.parent
        while current is not None:
            if current is view:
                return True
            current = current.parent
        return False

    def alive(self):
        current = self
        while current is not None:
            require(current.active, 'use after loan.end')
            current = current.parent

    def _conflicts(self, start, length, writing):
        for loan in self.root.loans:
            if loan is self or self.descends_from(loan):
                continue
            overlaps = start < loan.start + loan.length and loan.start < start + length
            require(not (length and loan.length and overlaps and (writing or not loan.readonly)),
                    'overlapping live loan')

    def borrow(self, offset, length, readonly):
        self.alive()
        require(type(offset) is int and type(length) is int and 0 <= offset <= self.length
                and 0 <= length <= self.length - offset, 'borrow outside logical view')
        require(self.start + offset + length <= self.root.length, 'borrow outside logical root')
        require(readonly or not self.readonly, 'mutable borrow of read-only view')
        self._conflicts(self.start + offset, length, not readonly)
        view = ByteView(self.root, self.start + offset, length, readonly, self)
        self.root.loans.append(view)
        return view

    def end(self):
        self.alive()
        require(self.parent is not None, 'loan.end requires a borrowed view')
        require(not any(loan.descends_from(self) for loan in self.root.loans), 'live child loan')
        self.active = False
        self.root.loans.remove(self)

    def _address(self, offset, writing):
        self.alive()
        require(type(offset) is int and 0 <= offset < self.length,
                'write outside logical view' if writing else 'read outside logical view')
        require(not writing or not self.readonly, 'store to read-only view')
        absolute = self.start + offset
        self._conflicts(absolute, 1, writing)
        return absolute

    def load(self, offset):
        return self.root.load(self._address(offset, False))

    def store(self, offset, value):
        self.root.store(self._address(offset, True), value)


def source_functions(source):
    source = bytes(source)
    found = re.findall(rb'^(fn (\w+)\([^\n]*\n.*?^end\n)', source, re.M | re.S)
    result = {name.decode(): body for body, name in found}
    require(len(result) == len(found), 'duplicate function')
    return result


def _parameters(text):
    fields = tuple(tuple(field.split(':')) for field in text.split(',') if field)
    require(all(len(field) == 2 and field[1] in (*WIDTHS, 'readbuf', 'mutbuf') for field in fields),
            'unsupported parameter type')
    require(len({field[0] for field in fields}) == len(fields), 'duplicate parameter')
    return fields


def _typed(value, kind):
    if kind in ('readbuf', 'mutbuf'):
        require(isinstance(value, ByteView), 'expected a logical view')
        value.alive()
        require(value.readonly == (kind == 'readbuf'), 'view mutability differs from declared type')
    else:
        require(kind in WIDTHS and isinstance(value, int) and 0 <= value < 1 << WIDTHS[kind],
                'scalar outside declared unsigned type')
    return value


class _RouteBoundary(Exception):
    pass


class FrameGetcwdSourceWalk:
    """Interpret exactly seven local functions; reject every other reached call.

    Route-boundary mode stops before earlier owners or the original dispatch;
    it does not pretend to execute those paths. All normal results come from
    walking the actual source through capture, getcwd and result publication.
    """

    def __init__(self, source=None):
        self.source = SOURCE.read_bytes() if source is None else bytes(source)
        self.bodies = source_functions(self.source)
        require(FRAME_HEADER + b''.join(self.bodies.values()) == self.source,
                'unexpected frame source outside functions or changed imports')
        require(set(WALK_FUNCTIONS) <= self.bodies.keys(), 'missing seven-function getcwd attachment')
        self.functions, self.signatures = {}, {}
        for name in WALK_FUNCTIONS:
            body = self.bodies[name].decode()
            signature = re.match(r'fn (\w+)\(([^)]*)\) -> \((\w+)\) effects\([^)]+\) entry\(start\)\n', body)
            require(signature is not None and signature[1] == name, 'unexpected function signature')
            self.signatures[name] = (_parameters(signature[2]), signature[3])
            blocks, raw_blocks = {}, []
            for match in re.finditer(r'^block (\w+)\(([^)]*)\)\n(.*?)(?=^block |^end$)', body, re.M | re.S):
                label, parameters, lines = match.groups()
                require(label not in blocks, 'duplicate block')
                instructions = tuple(GetcwdSourceWalk.parse(line) for line in lines.splitlines())
                require(bool(instructions) and instructions[-1][0] in ('return', 'jump', 'branch')
                        and all(row[0] == 'operation' for row in instructions[:-1]),
                        'block needs one final terminator')
                blocks[label] = (_parameters(parameters), instructions)
                raw_blocks.append(match[0])
            require(signature[0] + ''.join(raw_blocks) + 'end\n' == body, 'unparsed function content')
            require('start' in blocks and blocks['start'][0] == self.signatures[name][0],
                    'entry parameters differ from signature')
            self.functions[name] = blocks

    def run(self, before, lengths=None, *, step_budget=20000, stop_at=()):
        require(len(before) == 3, 'expected exactly three logical roots')
        require(type(step_budget) is int and step_budget >= 0, 'invalid finite step budget')
        stop_at = frozenset(stop_at)
        require(stop_at <= ROUTE_BOUNDARIES, 'unsupported route boundary')
        supplied_lengths = tuple(map(len, before)) if lengths is None else tuple(lengths)
        require(len(supplied_lengths) == 3, 'expected three root lengths')
        roots = tuple(ByteRoot(name, data) for name, data in zip(('raw', 'user', 'context'), before))
        views = tuple(root.view(length) for root, length in zip(roots, supplied_lengths))
        events, loan_events, calls, blocks_seen = [], [], [], []
        steps = 0

        def loans():
            return {id(loan) for root in roots for loan in root.loans}

        def invoke(function, incoming, incoming_types, depth=0):
            nonlocal steps
            require(function in self.functions, f'call outside seven-function walk: {function}')
            require(depth <= 2, 'call depth outside seven-function walk')
            parameters, result_kind = self.signatures[function]
            require(tuple(kind for _, kind in parameters) == incoming_types, 'call argument type mismatch')
            initial_loans = loans()
            calls.append(function)
            blocks, label = self.functions[function], 'start'
            while True:
                if function == EXPORT and label in stop_at:
                    raise _RouteBoundary(label)
                require(label in blocks, 'unknown branch block')
                parameters, instructions = blocks[label]
                require(tuple(kind for _, kind in parameters) == incoming_types
                        and len(parameters) == len(incoming), 'block argument type/count mismatch')
                values = {name: _typed(value, kind) for (name, kind), value in zip(parameters, incoming)}
                kinds = dict(parameters)
                blocks_seen.append((function, label))

                def arguments(names):
                    require(all(name in values for name in names), 'undefined source value')
                    return tuple(values[name] for name in names), tuple(kinds[name] for name in names)

                for instruction in instructions:
                    steps += 1
                    require(steps <= step_budget, 'frame source exceeded finite step budget')
                    tag = instruction[0]
                    if tag == 'return':
                        returned, returned_types = arguments((instruction[1],))
                        require(returned_types == (result_kind,), 'return type mismatch')
                        require(loans() == initial_loans, 'unended or consumed caller loan at return')
                        return _typed(returned[0], result_kind)
                    if tag in ('jump', 'branch'):
                        if tag == 'jump':
                            label, operands = instruction[1:]
                        else:
                            condition, yes, yes_operands, no, no_operands = instruction[1:]
                            condition_value, condition_types = arguments((condition,))
                            require(condition_types == ('bool',), 'branch condition is not bool')
                            label, operands = (yes, yes_operands) if condition_value[0] else (no, no_operands)
                        incoming, incoming_types = arguments(operands)
                        break
                    target, kind, operation, operands, attributes = instruction[1:]
                    supplied, operand_types = arguments(operands)
                    if operation == 'const':
                        require(not supplied and set(attributes) == {'value'}, 'unexpected const operands')
                        result = attributes['value']
                    elif operation == 'call':
                        require(set(attributes) == {'function'}, 'unexpected call attributes')
                        callee = attributes['function']
                        require(callee in self.signatures, f'call outside seven-function walk: {callee}')
                        require(kind == self.signatures[callee][1], 'call result type mismatch')
                        result = invoke(callee, supplied, operand_types, depth + 1)
                    else:
                        require(attributes == ({'mode': 'wrap'} if operation == 'int.cast' else {}),
                                'unexpected operation attributes')
                        if operation == 'buffer.len':
                            require(len(supplied) == 1 and operand_types[0] in ('readbuf', 'mutbuf')
                                    and kind == 'usize', 'buffer.len type mismatch')
                            supplied[0].alive()
                            result = supplied[0].length
                        elif operation in ('borrow.read_range', 'borrow.mut_range'):
                            readonly = operation == 'borrow.read_range'
                            require(len(supplied) == 3 and operand_types[0] in ('readbuf', 'mutbuf')
                                    and operand_types[1:] == ('usize', 'usize')
                                    and kind == ('readbuf' if readonly else 'mutbuf'), 'borrow type mismatch')
                            result = supplied[0].borrow(supplied[1], supplied[2], readonly)
                            loan_events.append(('borrow', result.root.name, result.start, result.length, readonly))
                        elif operation == 'loan.end':
                            require(len(supplied) == 1 and operand_types[0] in ('readbuf', 'mutbuf')
                                    and target == '_' and kind is None, 'loan.end type mismatch')
                            view = supplied[0]
                            view.end()
                            loan_events.append(('end', view.root.name, view.start, view.length, view.readonly))
                            continue
                        elif operation == 'buffer.load':
                            require(len(supplied) == 2 and operand_types[0] in ('readbuf', 'mutbuf')
                                    and operand_types[1] == 'usize' and kind == 'u8', 'buffer.load type mismatch')
                            view, offset = supplied
                            result = view.load(offset)
                            events.append(('read', view.root.name, view.start + offset, result))
                        elif operation == 'buffer.store':
                            require(operand_types == ('mutbuf', 'usize', 'u8') and target == '_'
                                    and kind is None, 'buffer.store type mismatch')
                            view, offset, value = supplied
                            view.store(offset, value)
                            events.append(('write', view.root.name, view.start + offset, value))
                            continue
                        elif operation == 'int.cast':
                            require(len(supplied) == 1 and operand_types[0] in WIDTHS and kind in WIDTHS,
                                    'cast type mismatch')
                            result = supplied[0] & ((1 << WIDTHS[kind]) - 1)
                        elif operation.startswith('compare.'):
                            require(len(supplied) == 2 and operand_types[0] == operand_types[1]
                                    and operand_types[0] in WIDTHS and kind == 'bool', 'compare type mismatch')
                            left, right = supplied
                            comparisons = {'compare.eq': left == right, 'compare.ne': left != right,
                                           'compare.lt': left < right, 'compare.le': left <= right,
                                           'compare.ge': left >= right, 'compare.gt': left > right}
                            require(operation in comparisons, 'unsupported comparison')
                            result = comparisons[operation]
                        elif operation in ('bool.and', 'bool.or'):
                            require(operand_types == ('bool', 'bool') and kind == 'bool', 'bool type mismatch')
                            result = (supplied[0] and supplied[1]) if operation == 'bool.and' else (supplied[0] or supplied[1])
                        elif operation == 'select':
                            require(operand_types == ('bool', kind, kind), 'select type mismatch')
                            result = supplied[1] if supplied[0] else supplied[2]
                        else:
                            require(kind in WIDTHS and kind != 'bool' and operand_types == (kind, kind),
                                    'integer operation type mismatch')
                            left, right = supplied
                            if operation == 'int.add.wrap':
                                result = (left + right) & ((1 << WIDTHS[kind]) - 1)
                            elif operation == 'int.sub.wrap':
                                result = (left - right) & ((1 << WIDTHS[kind]) - 1)
                            elif operation == 'int.mul.wrap':
                                result = (left * right) & ((1 << WIDTHS[kind]) - 1)
                            elif operation == 'bit.and':
                                result = left & right
                            elif operation == 'bit.or':
                                result = left | right
                            elif operation in ('int.shl.checked', 'int.shr.checked'):
                                require(0 <= right < WIDTHS[kind], 'shift outside word')
                                result = left << right if operation == 'int.shl.checked' else left >> right
                            else:
                                raise ValueError(f'unsupported frame operation: {operation}')
                    require(target != '_' and target not in values, 'duplicate or missing source binding')
                    values[target], kinds[target] = _typed(result, kind), kind
                else:
                    raise ValueError('block has no terminator')

        terminal = 'return'
        try:
            status = invoke(EXPORT, views, ('mutbuf',) * 3)
        except _RouteBoundary as stopped:
            terminal, status = str(stopped), None
        require(not loans(), 'unended loan at walk boundary')
        return dict(status=status, after=tuple(root.payload() for root in roots), terminal=terminal,
                    events=tuple(events), loan_events=tuple(loan_events), calls=tuple(calls),
                    blocks=tuple(blocks_seen), steps=steps, active_loans=0,
                    source_sha256=hashlib.sha256(self.source).hexdigest(), canaries_unchanged=True,
                    external_calls=0, native_owner_calls=0, guest_boots=0, runtime_qualified=False)
