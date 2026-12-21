"""Offline HIA source walks that stop at every external provider boundary.

No planner, VM owner, physical copier, native object or guest is implemented or
executed here. Post-provider blocks can be examined with explicit scalar and
plan-byte fixtures independently of a provider implementation.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import json
from pathlib import Path
import re
import struct
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import author_disk_init_getcwd_owned_frame as author
from vfs_getcwd_support import GetcwdSourceWalk

BASE = author.predecessor
MASK = (1 << 64) - 1
WIDTHS = {'u8': 8, 'u32': 32, 'u64': 64, 'usize': 64, 'bool': 1}
RAW_NAMES = ('r15', 'r14', 'r13', 'r12', 'r11', 'r10', 'r9', 'r8', 'rbp', 'rdi',
             'rsi', 'rdx', 'rcx', 'rbx', 'rax', 'rip', 'cs', 'flags', 'rsp', 'ss')
SAVED_NAMES = ('rax', 'rbx', 'rbp', 'rdi', 'rsi', 'rdx', 'r8', 'r9', 'r10',
               'r12', 'r13', 'r14', 'r15', 'rcx', 'r11', 'rsp')
ROOT_NAMES = ('raw', 'user', 'context')
STATS = dict(source_walks=0, complete_root_bytes_observed=0, external_boundaries=0)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def words(*values):
    return struct.pack('<' + 'Q' * len(values), *(value & MASK for value in values))


def word(payload, offset):
    return struct.unpack_from('<Q', payload, offset)[0]


def frame(number=79, address=0x600011, capacity=2, changes=None):
    registers = {name: ((index + 1) * 0x1020304050607081) & MASK
                 for index, name in enumerate(RAW_NAMES)}
    registers.update(rax=number, rdi=address, rsi=capacity, rip=0x40000180,
                     rsp=0x40002ff0, cs=0x43, ss=0x3b, flags=0x202)
    registers.update(rcx=registers['rip'], r11=registers['flags'])
    registers.update(changes or {})
    return words(*(registers[name] for name in RAW_NAMES))


def saved(raw):
    registers = dict(zip(RAW_NAMES, struct.unpack('<20Q', raw), strict=True))
    return words(*(registers[name] for name in SAVED_NAMES))


def roots(number=79, address=0x600011, capacity=2, changes=None, process=None):
    raw = frame(number, address, capacity, changes)
    user = bytes((index * 29 + 71) & 255 for index in range(4096))
    context = bytearray((index * 43 + 37) & 255 for index in range(BASE.CONTEXT_BYTES))
    context[BASE.PROCESS_AT:BASE.PROCESS_AT + 32] = words(*(process or (0, 0, 0, 0)))
    return raw, user, bytes(context)


def captured(before):
    after = [bytearray(payload) for payload in before]
    snapshot = saved(before[0])
    after[2][BASE.ADAPTER_AT:BASE.ADAPTER_AT + 16] = bytes(16)
    after[2][BASE.SAVED_AT:BASE.SAVED_AT + 128] = snapshot
    after[2][BASE.REQUEST_AT:BASE.REQUEST_AT + 136] = snapshot + bytes(8)
    return after


def published(before, result):
    after = [bytearray(payload) for payload in before]
    after[0][112:120] = words(result)
    after[2][BASE.ADAPTER_AT:BASE.ADAPTER_AT + 16] = words(1, result)
    return tuple(map(bytes, after))


def legacy_expected(before):
    capacity = word(before[0], 80)
    after = captured(before)
    if capacity < 2:
        result = -34
    else:
        address = word(before[0], 72)
        offset = address - 0x600000
        if offset < 0 or offset + 2 > 4096:
            result = -14
        else:
            after[1][offset:offset + 2] = b'/\0'
            result = 2
    return result, published(after, result)


def planner_boundary_expected(before):
    after = captured(before)
    after[2][BASE.STAGE_AT:BASE.STAGE_AT + 2] = b'/\0'
    after[2][BASE.PLAN_REQUEST_AT:BASE.PLAN_REQUEST_AT + 64] = words(
        int.from_bytes(b'HKUCQ001', 'little'), 1, 1, word(before[0], 72), 2, 0, 0, 0)
    return tuple(map(bytes, after))


@dataclass(eq=False)
class ByteRoot:
    name: str
    initial: bytes
    views: list = field(default_factory=list)

    def __post_init__(self):
        self.prefix = bytes(range(32))
        self.suffix = bytes(range(224, 256))
        self.image = bytearray(self.prefix + self.initial + self.suffix)

    def payload(self):
        require(self.image[:32] == self.prefix and self.image[32 + len(self.initial):] == self.suffix,
                'Root canary changed')
        return bytes(self.image[32:32 + len(self.initial)])


@dataclass(eq=False)
class View:
    root: ByteRoot
    offset: int
    length: int
    readonly: bool = False
    parent: object = None
    live: bool = True

    def ancestor_of(self, other):
        ancestor = other.parent
        while ancestor is not None:
            if ancestor is self:
                return True
            ancestor = ancestor.parent
        return False

    def access(self, offset, length, writing=False):
        require(self.live, 'Use after loan.end')
        require(0 <= offset <= self.length and 0 <= length <= self.length - offset,
                'Access outside logical view')
        require(not writing or not self.readonly, 'Write or mutable call through read-only view')
        start, end = self.offset + offset, self.offset + offset + length
        for other in self.root.views:
            if not other.live or other is self or other.ancestor_of(self):
                continue
            overlap = start < other.offset + other.length and other.offset < end
            require(not overlap or not (writing or not other.readonly), 'Access conflicts with a live loan')

    def borrow(self, offset, length, readonly):
        self.access(offset, length, writing=not readonly)
        child = View(self.root, self.offset + offset, length, readonly, self)
        self.root.views.append(child)
        return child

    def close(self):
        require(self.parent is not None and self.live, 'Invalid loan.end')
        require(not any(other.live and self.ancestor_of(other) for other in self.root.views),
                'Parent loan ended while a child is live')
        self.live = False

    def describe(self):
        return self.root.name, self.offset, self.length, self.readonly


class Boundary(Exception):
    def __init__(self, function, arguments):
        super().__init__(function)
        self.function = function
        self.arguments = tuple(value.describe() if isinstance(value, View) else value for value in arguments)


class SourceWalk:
    """Walk bounded ordinary source; never supply an external call result."""

    def __init__(self, source=None):
        self.source = author.SOURCE.read_bytes() if source is None else source
        text = self.source.decode()
        header = 'hia-asm.v1 ' + author.PROFILE + ' selfhost_elf\nexports(' + author.EXPORT + ')\n'
        require(text.startswith(header), 'Unexpected candidate source header')
        function_rows = re.findall(r'^(fn (\w+)\([^\n]*\n.*?^end\n)', text, re.M | re.S)
        import_rows = re.findall(r'^import [^\n]+\n', text, re.M)
        require(header + ''.join(import_rows) + ''.join(body for body, name in function_rows) == text,
                'Unparsed source bytes')
        self.functions = {}
        self.signatures = {}
        self.blocks = {}
        for declaration in import_rows:
            matched = re.fullmatch(r'import (\w+)\(([^)]*)\) -> \((\w+)\) effects\(([^)]*)\)\n', declaration)
            require(matched is not None, 'Unparsed import declaration')
            name, parameters, result, effects = matched.groups()
            self.signatures[name] = (tuple(parameters.split(',')), result)
        for body, name in function_rows:
            require(name not in self.functions and name not in self.signatures, 'Duplicate function')
            declaration = re.fullmatch(r'fn (\w+)\(([^)]*)\) -> \((\w+)\) effects\(([^)]*)\) entry\(start\)',
                                       body.splitlines()[0])
            require(declaration is not None, 'Unparsed function declaration')
            parameters = self.parameters(declaration[2])
            self.signatures[name] = (tuple(kind for variable, kind in parameters), declaration[3])
            self.functions[name] = body
        self.walkable = {author.EXPORT, author.getcwd.EXPORT, 'getcwd_read_word',
                         'uc_frame_adapter_apply', 'uc_frame_snapshot', *BASE.PRIVATE_NAMES.values()}
        require(self.walkable <= self.functions.keys(), 'Missing ordinary source functions')
        for name in self.walkable:
            blocks = {}
            identities = set()
            for matched in re.finditer(r'^block (\w+)\(([^)]*)\)\n(.*?)(?=^block |^end$)',
                                       self.functions[name], re.M | re.S):
                label, parameters, instructions = matched.groups()
                require(label not in blocks, 'Duplicate block')
                parsed_parameters = self.parameters(parameters)
                parsed = tuple(GetcwdSourceWalk.parse(line) for line in instructions.splitlines())
                local = [variable for variable, kind in parsed_parameters]
                local.extend(instruction[1] for instruction in parsed
                             if instruction[0] == 'operation' and instruction[1] != '_')
                require(len(local) == len(set(local)) and not identities.intersection(local),
                        'Function-wide SSA name reused')
                identities.update(local)
                blocks[label] = parsed_parameters, parsed
            require('start' in blocks, 'Missing start block')
            self.blocks[name] = blocks
        self.check_loans()

    @staticmethod
    def parameters(text):
        return tuple(tuple(field.split(':')) for field in text.split(',') if field)

    def check_loans(self):
        for function, blocks in self.blocks.items():
            for label, (parameters, instructions) in blocks.items():
                live = []
                for instruction in instructions:
                    if instruction[0] != 'operation':
                        require(not live, function + ':' + label + ' leaves live local loans')
                        continue
                    target, kind, operation, operands, attributes = instruction[1:]
                    if operation in ('borrow.read_range', 'borrow.mut_range'):
                        live.append(target)
                    elif operation == 'loan.end':
                        require(len(operands) == 1 and live and operands[0] == live[-1],
                                function + ':' + label + ' loan closure differs')
                        live.pop()
                require(not live, function + ':' + label + ' unterminated loans')

    def run(self, before, block='start', incoming=None):
        require(len(before) == 3, 'Expected three complete roots')
        storage = [ByteRoot(name, bytes(payload)) for name, payload in zip(ROOT_NAMES, before, strict=True)]
        roots_by_name = {root.name: View(root, 0, len(root.initial)) for root in storage}
        supplied = tuple(roots_by_name[name] for name in ROOT_NAMES) if incoming is None else tuple(
            roots_by_name[value] if isinstance(value, str) else value for value in incoming)
        events = []
        calls = []
        visits = []
        steps = 0

        def typecheck(value, kind):
            if kind in ('readbuf', 'mutbuf'):
                require(isinstance(value, View), 'Expected bounded buffer argument')
                value.access(0, value.length, writing=kind == 'mutbuf')
            else:
                require(kind in WIDTHS and isinstance(value, int) and 0 <= value < (1 << WIDTHS[kind]),
                        'Scalar outside declared type')

        def invoke(function, arguments, label='start', depth=0):
            nonlocal steps
            require(depth <= 8 and function in self.signatures, 'Unknown or excessive source call')
            if label == 'start':
                signature, result_kind = self.signatures[function]
                require(len(signature) == len(arguments), 'Call argument count mismatch')
                for value, kind in zip(arguments, signature, strict=True):
                    typecheck(value, kind)
            calls.append((function, tuple(value.describe() if isinstance(value, View) else value for value in arguments)))
            if function not in self.walkable:
                raise Boundary(function, arguments)
            initial_loans = {id(view) for root in storage for view in root.views if view.live}
            while True:
                visits.append((function, label))
                parameters, instructions = self.blocks[function][label]
                require(len(parameters) == len(arguments), 'Block argument count mismatch')
                values = dict(zip((variable for variable, kind in parameters), arguments, strict=True))
                for value, (variable, kind) in zip(arguments, parameters, strict=True):
                    typecheck(value, kind)
                for instruction in instructions:
                    steps += 1
                    require(steps <= 30000, 'Source walk exceeded finite step budget')
                    tag = instruction[0]
                    if tag == 'return':
                        result = values[instruction[1]]
                        typecheck(result, self.signatures[function][1])
                        require({id(view) for root in storage for view in root.views if view.live} == initial_loans,
                                'Function returned with changed loan lifetimes')
                        return result
                    if tag == 'jump':
                        label, operands = instruction[1:]
                        arguments = tuple(values[name] for name in operands)
                        break
                    if tag == 'branch':
                        condition, yes, yes_operands, no, no_operands = instruction[1:]
                        label, operands = (yes, yes_operands) if values[condition] else (no, no_operands)
                        arguments = tuple(values[name] for name in operands)
                        break
                    target, kind, operation, operands, attributes = instruction[1:]
                    supplied_values = tuple(values[name] for name in operands)
                    if operation == 'const':
                        result = attributes['value']
                    elif operation == 'call':
                        result = invoke(attributes['function'], supplied_values, depth=depth + 1)
                    elif operation == 'buffer.len':
                        require(supplied_values[0].live, 'Length read after loan.end')
                        result = supplied_values[0].length
                    elif operation == 'buffer.load':
                        view, offset = supplied_values
                        view.access(offset, 1)
                        result = view.root.image[32 + view.offset + offset]
                        events.append(('read', function, label, view.root.name, view.offset + offset, result))
                    elif operation == 'buffer.store':
                        view, offset, value = supplied_values
                        view.access(offset, 1, writing=True)
                        require(0 <= value < 256, 'Store value is not a byte')
                        view.root.image[32 + view.offset + offset] = value
                        events.append(('write', function, label, view.root.name, view.offset + offset, value))
                        continue
                    elif operation in ('borrow.read_range', 'borrow.mut_range'):
                        view, offset, extent = supplied_values
                        result = view.borrow(offset, extent, readonly=operation == 'borrow.read_range')
                        events.append(('borrow', function, label, result.describe()))
                    elif operation == 'loan.end':
                        supplied_values[0].close()
                        events.append(('end', function, label, supplied_values[0].describe()))
                        continue
                    elif operation == 'int.cast':
                        require(attributes == {'mode': 'wrap'}, 'Unexpected cast attributes')
                        result = supplied_values[0] & ((1 << WIDTHS[kind]) - 1)
                    elif operation in ('int.add.wrap', 'int.sub.wrap', 'int.mul.wrap'):
                        left, right = supplied_values
                        result = left + right if operation == 'int.add.wrap' else (
                            left - right if operation == 'int.sub.wrap' else left * right)
                        result &= (1 << WIDTHS[kind]) - 1
                    elif operation in ('int.shl.checked', 'int.shr.checked'):
                        require(0 <= supplied_values[1] < WIDTHS[kind], 'Shift exceeds word width')
                        result = supplied_values[0] << supplied_values[1] if operation == 'int.shl.checked' else (
                            supplied_values[0] >> supplied_values[1])
                    elif operation == 'bit.and':
                        result = supplied_values[0] & supplied_values[1]
                    elif operation == 'bit.or':
                        result = supplied_values[0] | supplied_values[1]
                    elif operation == 'bool.and':
                        result = bool(supplied_values[0] and supplied_values[1])
                    elif operation == 'bool.or':
                        result = bool(supplied_values[0] or supplied_values[1])
                    elif operation == 'bool.not':
                        result = not supplied_values[0]
                    elif operation == 'select':
                        result = supplied_values[1] if supplied_values[0] else supplied_values[2]
                    elif operation.startswith('compare.'):
                        left, right = supplied_values
                        comparisons = {'compare.eq': left == right, 'compare.ne': left != right,
                                       'compare.ge': left >= right, 'compare.le': left <= right,
                                       'compare.lt': left < right, 'compare.gt': left > right}
                        require(operation in comparisons, 'Unknown comparison')
                        result = comparisons[operation]
                    else:
                        raise ValueError('Unsupported source operation: ' + operation)
                    typecheck(result, kind)
                    values[target] = result
                else:
                    raise ValueError('Block lacks a terminator')

        status = None
        boundary = None
        try:
            status = invoke(author.EXPORT, supplied, label=block)
        except Boundary as observed:
            boundary = dict(function=observed.function, arguments=observed.arguments)
        after = tuple(root.payload() for root in storage)
        live_loans = tuple(view.describe() for root in storage for view in root.views if view.live)
        if boundary is None:
            require(not live_loans, 'Completed source walk retained a loan')
        STATS['source_walks'] += 1
        STATS['complete_root_bytes_observed'] += sum(map(len, after))
        STATS['external_boundaries'] += int(boundary is not None)
        return dict(status=status, boundary=boundary, after=after, events=tuple(events),
                    calls=tuple(calls), visits=tuple(visits), steps=steps, live_loans=live_loans,
                    native_calls=0, guest_executions=0, runtime_qualified=False)


def mutate_function(source, function, old, new):
    expression = rb'^fn ' + re.escape(function.encode()) + rb'\([^\n]*\n.*?^end\n'
    matched = re.search(expression, source, re.M | re.S)
    require(matched is not None and matched[0].count(old) == 1, 'Mutation site is not unique')
    return source[:matched.start()] + matched[0].replace(old, new, 1) + source[matched.end():]
