#!/usr/bin/env python3
"""Bounded ordinary HIA source model for frozen metadata components.

The input language is parsed, never evaluated as Python. This file performs no
native compilation, linking, library loading, guest work, or privileged effect.
Its observations concern this explicit source model, not released machine code.
"""
from __future__ import annotations

import argparse
from collections import Counter
from dataclasses import dataclass, field
import hashlib
import json
from pathlib import Path
import re
import struct
import sys


UINT_BITS = {"u8": 8, "u16": 16, "u32": 32, "u64": 64, "usize": 64}
VIEW_TYPES = {"readbuf", "mutbuf"}
TYPES = set(UINT_BITS) | VIEW_TYPES | {"bool"}
IDENT = r"[A-Za-z_][A-Za-z_0-9]*"
HEADER = "hia-asm.v1 hepta.hia.program.link-views.v1 selfhost_elf"
MAX_SOURCE_BYTES = 1024 * 1024
MAX_FUNCTIONS = 128
MAX_BLOCKS = 1536
MAX_STATEMENTS = 8192
MAX_INPUT_BYTES = 1024 * 1024
MAX_STEPS = 2000000
MAX_DEPTH = 32


class ModelError(ValueError):
    """Fail-closed model or language refusal, not a component return status."""


class ParseRefusal(ModelError):
    pass


class ContractRefusal(ModelError):
    pass


class ModelTrap(ModelError):
    pass


class BudgetRefusal(ModelError):
    pass


def require(ok, message, kind=ParseRefusal):
    if not ok:
        raise kind(message)


def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest()}


def exact_json(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            require(key not in result, "duplicate JSON key: " + key)
            result[key] = value
        return result
    try:
        return json.loads(raw, object_pairs_hook=pairs,
                          parse_constant=lambda value: (_ for _ in ()).throw(ParseRefusal("non-finite JSON")))
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise ParseRefusal("invalid JSON") from exc


def names(text):
    if not text:
        return ()
    values = tuple(part.strip() for part in text.split(","))
    require(all(re.fullmatch(IDENT, item) for item in values), "invalid value list")
    return values


def parameters(text):
    if not text:
        return ()
    result = []
    for part in text.split(","):
        match = re.fullmatch(rf"({IDENT}):({IDENT})", part.strip())
        require(match is not None, "invalid typed parameter")
        name, ty = match.groups()
        require(ty in TYPES, "unsupported parameter type: " + ty)
        result.append((name, ty))
    require(len(result) == len({name for name, _ in result}), "duplicate parameter")
    return tuple(result)


@dataclass(frozen=True)
class Instruction:
    name: str | None
    ty: str | None
    op: str
    args: tuple[str, ...]
    attrs: dict
    line: int


@dataclass(frozen=True)
class Terminator:
    op: str
    args: tuple[str, ...]
    targets: tuple[tuple[str, tuple[str, ...]], ...]
    line: int


@dataclass
class Block:
    name: str
    params: tuple[tuple[str, str], ...]
    body: list[Instruction] = field(default_factory=list)
    terminator: Terminator | None = None


@dataclass
class Function:
    name: str
    params: tuple[tuple[str, str], ...]
    result: str
    effects: frozenset[str]
    entry: str
    blocks: dict[str, Block] = field(default_factory=dict)


@dataclass
class Program:
    raw: bytes
    exports: tuple[str, ...]
    functions: dict[str, Function]
    structure: dict


def parse_program(raw):
    require(type(raw) is bytes and 0 < len(raw) <= MAX_SOURCE_BYTES, "source byte bound")
    try:
        text = raw.decode("ascii")
    except UnicodeError as exc:
        raise ParseRefusal("source is not ASCII") from exc
    require(text.endswith("\n") and "\r" not in text and "\0" not in text, "noncanonical line ending")
    lines = text.splitlines()
    require(all(line and line.strip() for line in lines), "blank source line")
    require(len(lines) >= 3 and lines[0] == HEADER, "unsupported source profile")
    export_match = re.fullmatch(r"exports\(([^()]*)\)", lines[1])
    require(export_match is not None, "missing exports; imports are unsupported")
    exports = names(export_match.group(1))
    require(exports and len(exports) == len(set(exports)), "empty or duplicate exports")
    functions, function, block = {}, None, None
    fn_pattern = rf"fn ({IDENT})\(([^()]*)\) -> \(({IDENT})\) effects\(([^()]*)\) entry\(({IDENT})\)"
    assign_pattern = rf"  (?:(?:({IDENT}):({IDENT}))|(_)) = ([a-z][a-z0-9_.]*)\(([^()]*)\)(?: (\{{.*\}}))?"
    for number, line in enumerate(lines[2:], 3):
        match = re.fullmatch(fn_pattern, line)
        if match:
            require(function is None, "nested function at line " + str(number))
            name, arguments, result, effects, entry = match.groups()
            require(name not in functions and result in (set(UINT_BITS) | {"bool"}), "function identity/result")
            effect_values = names(effects)
            require(set(effect_values) <= {"read", "write", "trap"} and len(effect_values) == len(set(effect_values)), "unsupported effects")
            function = Function(name, parameters(arguments), result, frozenset(effect_values), entry)
            functions[name] = function
            block = None
            continue
        if line == "end":
            require(function is not None and block is not None and block.terminator is not None, "incomplete function")
            function, block = None, None
            continue
        match = re.fullmatch(rf"block ({IDENT})\(([^()]*)\)", line)
        if match:
            require(function is not None and (block is None or block.terminator is not None), "unterminated block")
            name, args = match.groups()
            require(name not in function.blocks, "duplicate block")
            block = Block(name, parameters(args))
            function.blocks[name] = block
            continue
        require(block is not None and block.terminator is None, "unexpected source at line " + str(number))
        match = re.fullmatch(assign_pattern, line)
        if match:
            name, ty, discarded, op, args, attrs = match.groups()
            require(ty is None or ty in TYPES, "unsupported value type")
            attribute_values = exact_json(attrs) if attrs is not None else {}
            require(type(attribute_values) is dict, "operation attributes must be object")
            block.body.append(Instruction(name, ty, op, names(args), attribute_values, number))
            continue
        match = re.fullmatch(r"  ret\(([^()]*)\)", line)
        if match:
            block.terminator = Terminator("ret", names(match.group(1)), (), number)
            continue
        match = re.fullmatch(rf"  jump ({IDENT})\(([^()]*)\)", line)
        if match:
            block.terminator = Terminator("jump", (), ((match.group(1), names(match.group(2))),), number)
            continue
        match = re.fullmatch(rf"  branch ({IDENT}) ({IDENT})\(([^()]*)\) ({IDENT})\(([^()]*)\)", line)
        if match:
            condition, yes, yes_args, no, no_args = match.groups()
            block.terminator = Terminator("branch", (condition,), ((yes, names(yes_args)), (no, names(no_args))), number)
            continue
        raise ParseRefusal("unknown syntax at line " + str(number))
    require(function is None, "missing final end")
    require(all(name in functions for name in exports), "undefined export")
    require(len(functions) <= MAX_FUNCTIONS, "function bound")
    block_count = sum(len(fn.blocks) for fn in functions.values())
    statements = sum(len(b.body) + 1 for fn in functions.values() for b in fn.blocks.values())
    require(block_count <= MAX_BLOCKS and statements <= MAX_STATEMENTS, "program capacity bound")
    calls = validate_program(functions)
    return Program(raw, exports, functions, {"functions": len(functions), "blocks": block_count,
                   "statements": statements, "internal_call_sites": calls, "imports": 0,
                   "operations": sorted({i.op for f in functions.values() for b in f.blocks.values() for i in b.body})})


def validate_operation(instruction, env, function, functions):
    i = instruction
    require(all(arg in env for arg in i.args), "undefined block-local value at line " + str(i.line))
    arg_types = tuple(env[arg] for arg in i.args)
    op, attrs = i.op, i.attrs
    ordinary = {"const", "call", "int.cast"}
    require(op in ordinary or not attrs, "unexpected operation attributes")
    if op == "const":
        require(not arg_types and set(attrs) == {"value"}, "constant attributes")
        value = attrs["value"]
        if i.ty == "bool":
            require(type(value) is bool, "non-boolean constant")
        else:
            require(i.ty in UINT_BITS and type(value) is int and 0 <= value < 1 << UINT_BITS[i.ty], "unsigned constant range")
        return i.ty
    if op == "call":
        require(set(attrs) == {"function"} and type(attrs["function"]) is str and attrs["function"] in functions, "external or unknown call")
        callee = functions[attrs["function"]]
        require(arg_types == tuple(t for _, t in callee.params), "call argument signature")
        require(callee.effects <= function.effects, "uncovered call effects")
        return callee.result
    if op == "int.cast":
        require(attrs == {"mode": "wrap"} and len(arg_types) == 1 and arg_types[0] in UINT_BITS and i.ty in UINT_BITS, "unsupported integer cast")
        return i.ty
    if op == "buffer.len":
        require(len(arg_types) == 1 and arg_types[0] in VIEW_TYPES, "buffer length types")
        return "usize"
    if op == "buffer.load":
        require(len(arg_types) == 2 and arg_types[0] in VIEW_TYPES and arg_types[1] == "usize" and "read" in function.effects, "buffer load types/effects")
        return "u8"
    if op == "buffer.store":
        require(arg_types == ("mutbuf", "usize", "u8") and "write" in function.effects, "buffer store types/effects")
        return None
    if op == "loan.end":
        require(len(arg_types) == 1 and arg_types[0] in VIEW_TYPES, "loan end types")
        return None
    if op in {"borrow.read", "borrow.mut", "borrow.read_range", "borrow.mut_range"}:
        ranged = op.endswith("_range")
        mutable = op.startswith("borrow.mut")
        require(len(arg_types) == (3 if ranged else 1) and arg_types[0] in VIEW_TYPES, "borrow argument types")
        require(not mutable or arg_types[0] == "mutbuf", "mutable borrow from read-only root")
        require(not ranged or arg_types[1:] == ("usize", "usize"), "borrow range types")
        return "mutbuf" if mutable else "readbuf"
    if op == "select":
        require(len(arg_types) == 3 and arg_types[0] == "bool" and arg_types[1] == arg_types[2] and arg_types[1] in set(UINT_BITS) | {"bool"}, "select types")
        return arg_types[1]
    if op in {"bool.and", "bool.or"}:
        require(arg_types == ("bool", "bool"), "boolean operation types")
        return "bool"
    if op == "bool.not":
        require(arg_types == ("bool",), "boolean not types")
        return "bool"
    if op.startswith("compare."):
        require(op in {"compare.eq", "compare.ne", "compare.lt", "compare.le", "compare.gt", "compare.ge"}, "unknown comparison")
        require(len(arg_types) == 2 and arg_types[0] == arg_types[1], "comparison types")
        require(arg_types[0] in UINT_BITS or (arg_types[0] == "bool" and op in {"compare.eq", "compare.ne"}), "unsupported comparison type")
        return "bool"
    if op in {"int.add.wrap", "int.sub.wrap", "int.mul.wrap", "int.shl.checked", "int.shr.checked", "bit.and", "bit.or", "bit.xor"}:
        require(len(arg_types) == 2 and arg_types[0] == arg_types[1] and arg_types[0] in UINT_BITS, "integer operation types")
        return arg_types[0]
    raise ParseRefusal("unsupported operation: " + op)


def validate_program(functions):
    call_count = 0
    graph = {name: set() for name in functions}
    for fn in functions.values():
        require(fn.entry in fn.blocks, "undefined entry block")
        require(tuple(t for _, t in fn.params) == tuple(t for _, t in fn.blocks[fn.entry].params), "entry argument signature")
        definitions = set()
        for block in fn.blocks.values():
            env = dict(block.params)
            require(not definitions.intersection(env), "repeated function SSA definition")
            definitions.update(env)
            for instruction in block.body:
                expected_type = validate_operation(instruction, env, fn, functions)
                require(instruction.ty == expected_type, "result type mismatch at line " + str(instruction.line))
                require((instruction.name is None) == (expected_type is None), "discard/value mismatch")
                if instruction.name is not None:
                    require(instruction.name not in definitions, "repeated SSA value")
                    env[instruction.name] = instruction.ty
                    definitions.add(instruction.name)
                if instruction.op == "call":
                    call_count += 1
                    graph[fn.name].add(instruction.attrs["function"])
            term = block.terminator
            require(term is not None and all(a in env for a in term.args), "invalid block terminator")
            if term.op == "ret":
                require(len(term.args) == 1 and env[term.args[0]] == fn.result, "return signature")
            if term.op == "branch":
                require(len(term.args) == 1 and env[term.args[0]] == "bool", "branch condition type")
            for target, args in term.targets:
                require(target in fn.blocks and all(a in env for a in args), "undefined edge")
                require(tuple(env[a] for a in args) == tuple(t for _, t in fn.blocks[target].params), "branch/jump argument signature")
    complete, active = set(), set()
    def walk(name):
        require(name not in active, "recursive internal call graph")
        if name in complete:
            return
        active.add(name)
        for callee in graph[name]:
            walk(callee)
        active.remove(name)
        complete.add(name)
    for name in graph:
        walk(name)
    return call_count


@dataclass(eq=False)
class View:
    storage: bytearray
    start: int
    length: int
    mutable: bool
    label: str
    parent: View | None = None
    owner_frame: int | None = None
    active: bool = True
    children: list[View] = field(default_factory=list)

    def __post_init__(self):
        require(type(self.storage) is bytearray, "backing allocation must be bytearray", ContractRefusal)
        require(type(self.start) is int and type(self.length) is int and 0 <= self.start <= len(self.storage)
                and 0 <= self.length <= len(self.storage) - self.start <= MAX_INPUT_BYTES,
                "view outside bounded allocation", ContractRefusal)
        require(type(self.mutable) is bool and type(self.label) is str and self.label, "view descriptor types", ContractRefusal)

    def check(self, allow_children=False):
        cursor = self
        while cursor is not None:
            require(cursor.active, "access through ended loan", ContractRefusal)
            cursor = cursor.parent
        require(allow_children or not any(c.active for c in self.children), "parent used while child loan is live", ContractRefusal)


def overlap(left, right):
    return (left.storage is right.storage and left.start < right.start + right.length
            and right.start < left.start + left.length)


def check_values(params, values):
    require(len(params) == len(values), "model argument count", ContractRefusal)
    views = []
    for (_, ty), value in zip(params, values):
        if ty in VIEW_TYPES:
            require(isinstance(value, View) and value.mutable == (ty == "mutbuf"), "view permission type", ContractRefusal)
            value.check()
            views.append(value)
        elif ty == "bool":
            require(type(value) is bool, "boolean model argument", ContractRefusal)
        else:
            require(type(value) is int and 0 <= value < (1 << UINT_BITS[ty]), "unsigned model argument", ContractRefusal)
    for number, left in enumerate(views):
        for right in views[number + 1:]:
            require(not overlap(left, right) or not (left.mutable or right.mutable), "mutable view alias violates caller contract", ContractRefusal)


class Machine:
    def __init__(self, program, step_limit=MAX_STEPS, depth_limit=MAX_DEPTH):
        require(isinstance(program, Program), "parsed program required", ContractRefusal)
        require(type(step_limit) is int and 0 < step_limit <= MAX_STEPS, "step limit", ContractRefusal)
        require(type(depth_limit) is int and 0 < depth_limit <= MAX_DEPTH, "depth limit", ContractRefusal)
        self.program, self.step_limit, self.depth_limit = program, step_limit, depth_limit
        self.reset()

    def reset(self):
        self.steps, self.depth_peak, self.frame_counter = 0, 0, 0
        self.function_entries, self.block_entries = Counter(), Counter()
        self.operations, self.branches = Counter(), Counter()
        self.read_counts, self.write_counts = Counter(), Counter()
        self.write_positions, self.read_positions = {}, {}
        self.event_hash = hashlib.sha256()
        self.loans_created, self.loans_ended = 0, 0

    def tick(self):
        self.steps += 1
        require(self.steps <= self.step_limit, "source-model step budget exceeded", BudgetRefusal)

    def access_event(self, kind, view, position, value):
        absolute = view.start + position
        counts = self.read_counts if kind == "read" else self.write_counts
        positions = self.read_positions if kind == "read" else self.write_positions
        counts[view.label] += 1
        positions.setdefault(view.label, set()).add(absolute)
        raw = f"{kind}:{view.label}:{absolute}:{value}\n".encode("ascii")
        self.event_hash.update(raw)

    def call_export(self, name, values):
        require(name in self.program.exports, "not an exported function", ContractRefusal)
        self.reset()
        check_values(self.program.functions[name].params, values)
        return self.call_internal(name, tuple(values), 1)

    def call_internal(self, name, values, depth):
        self.tick()
        require(depth <= self.depth_limit, "source-model call-depth limit exceeded", BudgetRefusal)
        self.depth_peak = max(self.depth_peak, depth)
        fn = self.program.functions[name]
        check_values(fn.params, values)
        self.function_entries[name] += 1
        self.frame_counter += 1
        frame, frame_loans = self.frame_counter, []
        block_name, block_values = fn.entry, values
        while True:
            self.tick()
            block = fn.blocks[block_name]
            self.block_entries[fn.name + "." + block_name] += 1
            check_values(block.params, block_values)
            env = dict(zip((n for n, _ in block.params), block_values))
            for instruction in block.body:
                self.tick()
                args = tuple(env[arg] for arg in instruction.args)
                self.operations[instruction.op] += 1
                value = self.operation(instruction, args, depth, frame, frame_loans)
                if instruction.name is not None:
                    env[instruction.name] = value
            self.tick()
            term = block.terminator
            if term.op == "ret":
                require(not any(v.active for v in frame_loans), "function returned with a live local loan", ContractRefusal)
                value = env[term.args[0]]
                check_values((("result", fn.result),), (value,))
                return value
            if term.op == "jump":
                target, arguments = term.targets[0]
            else:
                condition = env[term.args[0]]
                require(type(condition) is bool, "non-boolean branch value", ModelTrap)
                self.branches[fn.name + "." + block_name + (":true" if condition else ":false")] += 1
                target, arguments = term.targets[0 if condition else 1]
            # Evaluate every incoming value before replacing the block environment.
            block_values = tuple(env[arg] for arg in arguments)
            block_name = target

    def operation(self, instruction, args, depth, frame, frame_loans):
        op, ty, attrs = instruction.op, instruction.ty, instruction.attrs
        if op == "const":
            return attrs["value"]
        if op == "call":
            return self.call_internal(attrs["function"], args, depth + 1)
        if op == "int.cast":
            return args[0] & ((1 << UINT_BITS[ty]) - 1)
        if op == "select":
            return args[1] if args[0] else args[2]
        if op == "bool.and":
            return args[0] and args[1]
        if op == "bool.or":
            return args[0] or args[1]
        if op == "bool.not":
            return not args[0]
        if op.startswith("compare."):
            a, b = args
            if op == "compare.eq": return a == b
            if op == "compare.ne": return a != b
            if op == "compare.lt": return a < b
            if op == "compare.le": return a <= b
            if op == "compare.gt": return a > b
            if op == "compare.ge": return a >= b
            raise ModelTrap("unreachable unknown comparison")
        if op == "loan.end":
            view = args[0]
            view.check()
            require(view.parent is not None and view.owner_frame == frame, "ending a root or another call frame's loan", ContractRefusal)
            view.active = False
            self.loans_ended += 1
            return None
        if op.startswith("borrow."):
            parent = args[0]
            parent.check(allow_children=True)
            start, length = args[1:] if op.endswith("_range") else (0, parent.length)
            require(start <= parent.length and length <= parent.length - start, "borrow range outside view", ModelTrap)
            mutable = op.startswith("borrow.mut")
            require(not mutable or parent.mutable, "mutable loan from read-only view", ContractRefusal)
            child = View(parent.storage, parent.start + start, length, mutable, parent.label, parent, frame)
            for sibling in parent.children:
                require(not sibling.active or not overlap(child, sibling) or not (child.mutable or sibling.mutable), "overlapping mutable sibling loans", ContractRefusal)
            parent.children.append(child)
            frame_loans.append(child)
            self.loans_created += 1
            return child
        if op.startswith("buffer."):
            view = args[0]
            view.check()
            if op == "buffer.len":
                return view.length
            position = args[1]
            require(position < view.length, "buffer access outside view", ModelTrap)
            if op == "buffer.load":
                value = view.storage[view.start + position]
                self.access_event("read", view, position, value)
                return value
            if op == "buffer.store":
                require(view.mutable, "write through read-only view", ContractRefusal)
                value = args[2]
                view.storage[view.start + position] = value
                self.access_event("write", view, position, value)
                return None
            raise ModelTrap("unreachable unknown buffer operation")
        mask = (1 << UINT_BITS[ty]) - 1
        a, b = args
        if op == "int.add.wrap": return (a + b) & mask
        if op == "int.sub.wrap": return (a - b) & mask
        if op == "int.mul.wrap": return (a * b) & mask
        if op == "bit.and": return a & b
        if op == "bit.or": return a | b
        if op == "bit.xor": return a ^ b
        if op in {"int.shl.checked", "int.shr.checked"}:
            require(b < UINT_BITS[ty], "checked shift count outside type width", ModelTrap)
            return ((a << b) & mask) if op == "int.shl.checked" else a >> b
        raise ModelTrap("unreachable unsupported operation")

    def receipt(self):
        return {"steps": self.steps, "step_limit": self.step_limit,
                "maximum_call_depth": self.depth_peak, "call_depth_limit": self.depth_limit,
                "function_entries": dict(sorted(self.function_entries.items())),
                "block_entries": dict(sorted(self.block_entries.items())),
                "operation_counts": dict(sorted(self.operations.items())),
                "branch_counts": dict(sorted(self.branches.items())),
                "buffer_byte_reads": dict(sorted(self.read_counts.items())),
                "buffer_byte_writes": dict(sorted(self.write_counts.items())),
                "written_positions": {k: sorted(v) for k, v in sorted(self.write_positions.items())},
                "loans_created": self.loans_created, "loans_ended": self.loans_ended,
                "access_event_sha256": self.event_hash.hexdigest()}


def scalar_fixture(op, ty="u64", result=None, attributes=""):
    result = ty if result is None else result
    suffix = " " + attributes if attributes else ""
    return (HEADER + "\nexports(probe)\n"
            + f"fn probe(a:{ty},b:{ty}) -> ({result}) effects(trap) entry(start)\n"
            + f"block start(a:{ty},b:{ty})\n  out:{result} = {op}(a,b){suffix}\n  ret(out)\nend\n").encode()


def evaluator_controls():
    """Independent small language controls; these are source-model calls only."""
    rows = []
    def accepted(name, raw, values, expected, step_limit=MAX_STEPS, depth_limit=MAX_DEPTH):
        program = parse_program(raw)
        machine = Machine(program, step_limit, depth_limit)
        result = machine.call_export("probe", values)
        require(type(result) is type(expected) and result == expected, "evaluator control failed: " + name, ModelError)
        rows.append({"name": name, "kind": "accepted", "result": result,
                     "fixture": identity(raw), "steps": machine.steps, "depth": machine.depth_peak})
        return machine
    def refused(name, raw, error, values=(), stage="model", step_limit=MAX_STEPS, depth_limit=MAX_DEPTH):
        try:
            program = parse_program(raw)
            if stage == "parse":
                raise ModelError("control unexpectedly parsed: " + name)
            Machine(program, step_limit, depth_limit).call_export("probe", values)
        except error as exc:
            rows.append({"name": name, "kind": "refused", "refusal": type(exc).__name__,
                         "reason": str(exc), "fixture": identity(raw)})
        else:
            raise ModelError("control unexpectedly accepted: " + name)
    maximum = (1 << 64) - 1
    accepted("u64-add-wrap", scalar_fixture("int.add.wrap"), (maximum, 1), 0)
    accepted("u64-sub-wrap", scalar_fixture("int.sub.wrap"), (0, 1), maximum)
    accepted("u64-multiply-wrap", scalar_fixture("int.mul.wrap"), ((1 << 63) + 1, 2), 2)
    accepted("u8-add-wrap", scalar_fixture("int.add.wrap", "u8"), (255, 1), 0)
    accepted("u8-multiply-wrap", scalar_fixture("int.mul.wrap", "u8"), (129, 2), 2)
    accepted("usize-is-u64", scalar_fixture("int.add.wrap", "usize"), (maximum, 1), 0)
    accepted("unsigned-high-bit-order", scalar_fixture("compare.gt", result="bool"), (1 << 63, 1), True)
    accepted("unsigned-equal", scalar_fixture("compare.le", result="bool"), (maximum, maximum), True)
    accepted("left-shift-discards-high-bits", scalar_fixture("int.shl.checked"), (maximum, 1), maximum - 1)
    accepted("right-shift-is-logical", scalar_fixture("int.shr.checked"), (1 << 63, 63), 1)
    accepted("zero-shift", scalar_fixture("int.shr.checked"), (maximum, 0), maximum)
    refused("shift-64-refused", scalar_fixture("int.shl.checked"), ModelTrap, (1, 64))
    refused("u8-shift-8-refused", scalar_fixture("int.shr.checked", "u8"), ModelTrap, (255, 8))
    cast = (HEADER + "\nexports(probe)\nfn probe(a:u64) -> (u64) effects() entry(start)\n"
            "block start(a:u64)\n  low:u8 = int.cast(a) {\"mode\":\"wrap\"}\n"
            "  wide:u64 = int.cast(low) {\"mode\":\"wrap\"}\n  ret(wide)\nend\n").encode()
    accepted("cast-widths", cast, (0x123456789ABCDEAF,), 0xAF)
    selection = (HEADER + "\nexports(probe)\nfn probe(c:bool,a:u64,b:u64) -> (u64) effects() entry(start)\n"
                 "block start(c:bool,a:u64,b:u64)\n  chosen:u64 = select(c,a,b)\n  ret(chosen)\nend\n").encode()
    accepted("select-true", selection, (True, 7, 9), 7)
    accepted("select-false", selection, (False, 7, 9), 9)
    loop = (HEADER + "\nexports(probe)\nfn probe(a:u64,b:u64,n:u64) -> (u64) effects() entry(start)\n"
            "block start(a:u64,b:u64,n:u64)\n  jump loop(a,b,n)\n"
            "block loop(x:u64,y:u64,k:u64)\n  zero:u64 = const() {\"value\":0}\n"
            "  more:bool = compare.gt(k,zero)\n  branch more again(x,y,k) done(x)\n"
            "block again(ax:u64,ay:u64,ak:u64)\n  one:u64 = const() {\"value\":1}\n"
            "  next:u64 = int.sub.wrap(ak,one)\n  jump loop(ay,ax,next)\n"
            "block done(value:u64)\n  ret(value)\nend\n").encode()
    accepted("parallel-edge-swap-once", loop, (11, 29, 1), 29)
    accepted("parallel-edge-swap-twice", loop, (11, 29, 2), 11)
    refused("step-budget", loop, (BudgetRefusal), (11, 29, 100), step_limit=20)
    nested = (HEADER + "\nexports(probe)\nfn probe(a:u64) -> (u64) effects() entry(start)\n"
              "block start(a:u64)\n  value:u64 = call(a) {\"function\":\"helper\"}\n  ret(value)\nend\n"
              "fn helper(h:u64) -> (u64) effects() entry(start)\nblock start(h:u64)\n  ret(h)\nend\n").encode()
    accepted("internal-call", nested, (maximum,), maximum)
    refused("call-depth-budget", nested, BudgetRefusal, (maximum,), depth_limit=1)
    load = (HEADER + "\nexports(probe)\nfn probe(b:readbuf,p:usize) -> (u8) effects(read,trap) entry(start)\n"
            "block start(b:readbuf,p:usize)\n  value:u8 = buffer.load(b,p)\n  ret(value)\nend\n").encode()
    storage = bytearray([9, 31, 87, 255])
    accepted("load-view-relative", load, (View(storage, 1, 2, False, "allocation"), 1), 87)
    refused("load-boundary", load, ModelTrap, (View(storage, 1, 2, False, "allocation"), 2))
    store = (HEADER + "\nexports(probe)\nfn probe(b:mutbuf,p:usize,v:u8) -> (u8) effects(write,trap) entry(start)\n"
             "block start(b:mutbuf,p:usize,v:u8)\n  _ = buffer.store(b,p,v)\n  ret(v)\nend\n").encode()
    accepted("store-view-relative", store, (View(storage, 1, 2, True, "allocation"), 1, 44), 44)
    require(storage == bytearray([9, 31, 44, 255]), "store control complete allocation", ModelError)
    refused("store-boundary", store, ModelTrap, (View(storage, 1, 2, True, "allocation"), 2, 8))
    require(storage == bytearray([9, 31, 44, 255]), "refused store changed allocation", ModelError)
    alias = (HEADER + "\nexports(probe)\nfn probe(a:readbuf,b:mutbuf) -> (u32) effects() entry(start)\n"
             "block start(a:readbuf,b:mutbuf)\n  result:u32 = const() {\"value\":0}\n  ret(result)\nend\n").encode()
    refused("mutable-input-alias", alias, ContractRefusal,
            (View(storage, 0, 3, False, "allocation"), View(storage, 2, 2, True, "allocation")))
    ro_alias = alias.replace(b"b:mutbuf", b"b:readbuf")
    accepted("overlapping-readonly-roots", ro_alias,
             (View(storage, 0, 3, False, "allocation"), View(storage, 2, 2, False, "allocation")), 0)
    loan = (HEADER + "\nexports(probe)\nfn probe(b:mutbuf) -> (u8) effects(read,write,trap) entry(start)\n"
            "block start(b:mutbuf)\n  offset:usize = const() {\"value\":1}\n"
            "  size:usize = const() {\"value\":2}\n  child:mutbuf = borrow.mut_range(b,offset,size)\n"
            "  zero:usize = const() {\"value\":0}\n  value:u8 = const() {\"value\":73}\n"
            "  _ = buffer.store(child,zero,value)\n  _ = loan.end(child)\n  ret(value)\nend\n").encode()
    accepted("bounded-mutable-loan", loan, (View(storage, 0, 4, True, "allocation"),), 73)
    require(storage == bytearray([9, 73, 44, 255]), "loan relative write", ModelError)
    bad_parent = loan.replace(b"  _ = buffer.store(child,zero,value)\n", b"  blocked:u8 = buffer.load(b,zero)\n")
    refused("parent-read-with-live-loan", bad_parent, ContractRefusal, (View(storage, 0, 4, True, "allocation"),))
    leaked = loan.replace(b"  _ = loan.end(child)\n", b"")
    refused("unclosed-local-loan", leaked, ContractRefusal, (View(storage, 0, 4, True, "allocation"),))
    ended = loan.replace(b"  ret(value)\n", b"  late:u8 = buffer.load(child,zero)\n  ret(late)\n")
    refused("use-after-loan-end", ended, ContractRefusal, (View(storage, 0, 4, True, "allocation"),))
    outside = loan.replace(b'"value":2', b'"value":4')
    refused("loan-range-bound", outside, ModelTrap, (View(storage, 0, 4, True, "allocation"),))
    refuse_parse = [
        ("unknown-operation", scalar_fixture("int.div.native")),
        ("extra-attributes", scalar_fixture("int.add.wrap", attributes='{"privileged":true}')),
        ("undefined-block-value", scalar_fixture("int.add.wrap").replace(b"(a,b)\n", b"(a,missing)\n")),
        ("duplicate-SSA", scalar_fixture("int.add.wrap").replace(b"  ret(out)", b"  out:u64 = int.add.wrap(a,b)\n  ret(out)")),
        ("import-declaration", nested.replace(b"fn probe", b"imports(other)\nfn probe", 1)),
        ("external-call", nested.replace(b'"helper"', b'"outside"', 1)),
        ("recursive-call", nested.replace(b'"helper"', b'"probe"', 1)),
        ("edge-arity", loop.replace(b"jump loop(a,b,n)", b"jump loop(a,b)")),
        ("unknown-type", scalar_fixture("int.add.wrap").replace(b"u64", b"i64")),
        ("duplicate-JSON-key", loan.replace(b'{"value":1}', b'{"value":1,"value":2}')),
        ("readonly-store", store.replace(b"b:mutbuf", b"b:readbuf")),
        ("incorrect-result-type", scalar_fixture("compare.lt")),
    ]
    for name, raw in refuse_parse:
        refused(name, raw, ParseRefusal, stage="parse")
    return rows


BRK_MAGIC = int.from_bytes(b"HIABRK01", "little")
TASK_LIMIT = 0x7FFFFFFFF000
U64_MAX = (1 << 64) - 1


def words(values):
    return b"".join(struct.pack("<Q", value) for value in values)


def baseline_brk(epoch=1):
    start = 0x40008000
    return words((BRK_MAGIC, 1, epoch, start, start + 0x3456, start + 0x40000, start, start + 0x40000))


def valid_brk(raw):
    if len(raw) != 64:
        return False
    magic, version, epoch, minimum, current, ceiling, start, end = struct.unpack("<8Q", raw)
    return (magic == BRK_MAGIC and version == 1 and epoch != 0
            and start % 4096 == 0 and end % 4096 == 0 and start >= 4096
            and start < end <= TASK_LIMIT and end - start <= 64 * 4096
            and start <= minimum <= current <= ceiling <= end)


def snapshot_expected(state, limits, before):
    if (len(state), len(limits), len(before)) != (64, 16, 104):
        return 1, before
    if not valid_brk(state):
        return 2, before
    soft, hard = struct.unpack("<2Q", limits)
    if soft > hard:
        return 3, before
    return 0, b"HIRLDAT1" + words((1, 2)) + limits + state


def snapshot_cases():
    state, limits, before = baseline_brk(), words((0, U64_MAX)), bytes([0xA5]) * 104
    yield "baseline-byte-limit-is-not-address-ceiling", state, limits, before
    for soft in (0, 1, 4095, 4096, 1 << 63, U64_MAX - 1, U64_MAX):
        for hard in (0, 1, 4095, 4096, 1 << 63, U64_MAX - 1, U64_MAX):
            yield f"limit-pair-{soft}-{hard}", state, words((soft, hard)), before
    yield "maximum-brk-epoch-readonly", baseline_brk(U64_MAX), limits, before
    for index in range(8):
        original = list(struct.unpack("<8Q", state))
        for bit in range(64):
            changed = original.copy()
            changed[index] ^= 1 << bit
            yield f"brk-word-{index}-bit-{bit}", words(changed), limits, before
    for root_index, value in enumerate((state, limits, before)):
        for length in (0, len(value) - 1, len(value) + 1):
            roots = [state, limits, before]
            roots[root_index] = (value + b"\xD3")[:length]
            yield f"shape-root-{root_index}-length-{length}", *roots
    for byte in (0, 0xFF, 0x39):
        yield f"overwrite-complete-output-{byte}", state, limits, bytes([byte]) * 104


def run_buffer_case(program, export, case_name, inputs, before, expected_status, expected_output, shape_refusal=None):
    all_payloads = tuple(inputs) + (before,)
    labels = tuple("input" + str(i) for i in range(len(inputs))) + ("output",)
    prefix, suffix = bytes(range(17)), bytes(range(201, 224))
    storages = [bytearray(prefix + value + suffix) for value in all_payloads]
    initial = [bytes(value) for value in storages]
    views = [View(storage, len(prefix), len(payload), i == len(inputs), label)
             for i, (storage, payload, label) in enumerate(zip(storages, all_payloads, labels))]
    machine = Machine(program)
    status = machine.call_export(export, views)
    require(type(status) is int and status == expected_status, "status mismatch: " + case_name, ModelError)
    require(len(expected_output) == len(before), "oracle output shape", ModelError)
    observed = bytes(storages[-1][len(prefix):len(prefix) + len(before)])
    require(observed == expected_output, "complete output mismatch: " + case_name, ModelError)
    for number, storage in enumerate(storages):
        require(bytes(storage[:len(prefix)]) == prefix and bytes(storage[-len(suffix):]) == suffix,
                "guard changed: " + case_name, ModelError)
        if number < len(inputs):
            require(bytes(storage) == initial[number], "read-only input changed: " + case_name, ModelError)
    if expected_status != 0:
        require(not machine.write_counts, "refusal performed a store: " + case_name, ModelError)
    if shape_refusal is not None and expected_status == shape_refusal:
        require(not machine.read_counts and not machine.write_counts, "shape refusal touched payload: " + case_name, ModelError)
    if expected_status == 0:
        wanted = set(range(len(prefix), len(prefix) + len(before)))
        require(machine.write_positions.get("output", set()) == wanted, "success did not assign all output bytes: " + case_name, ModelError)
    return {"case": case_name, "input_bytes": [len(x) for x in inputs],
            "input_sha256": [hashlib.sha256(x).hexdigest() for x in inputs],
            "before": identity(before), "expected_status": expected_status, "observed_status": status,
            "expected_output": identity(expected_output), "observed_output": identity(observed),
            "full_output_compared_bytes": len(before), "readonly_compared_bytes": sum(map(len, inputs)),
            "guards_compared_bytes": (len(prefix) + len(suffix)) * len(storages),
            "source_model": machine.receipt()}


def write_checked(path, raw):
    require(not path.exists(), "output file must be fresh", ModelError)
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        path.write_bytes(raw)
        require(path.read_bytes() == raw, "output byte readback differs", ModelError)
    except BaseException:
        path.unlink(missing_ok=True)
        raise


def json_bytes(value):
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode("utf-8")


def snapshot_campaign(root, output):
    root, output = root.resolve(), output.resolve()
    require(not output.exists(), "output directory must be fresh", ModelError)
    names = ("src/disk_init_data_rlimit_snapshot.hepta",
             "compatibility/disk-init-data-rlimit-snapshot-abi.json",
             "compatibility/disk-init-data-rlimit-snapshot-static-proof.json",
             "tools/author_disk_init_data_rlimit_snapshot.py",
             "docs/disk-init-data-rlimit-snapshot.md")
    raw_inputs = {name: (root / name).read_bytes() for name in names}
    own_path = Path(__file__).resolve()
    own_raw = own_path.read_bytes()
    abi = exact_json(raw_inputs[names[1]])
    source = raw_inputs[names[0]]
    require(hashlib.sha256(source).hexdigest() == abi["source_sha256"]
            == "58c4dcf6b7065334667b771da213e9be1ebccc1bac2ae7536209bfcac19feaf7", "frozen snapshot source mismatch")
    program = parse_program(source)
    export = "native_disk_init_data_rlimit_snapshot"
    require(program.exports == (export,) and abi["export"] == export
            and abi["parameters"] == ["readbuf", "readbuf", "mutbuf"]
            and abi["exact_root_bytes"] == [64, 16, 104] and abi["result"] == "u32", "snapshot ABI mismatch")
    controls = evaluator_controls()
    cases = []
    for name, state, limits, before in snapshot_cases():
        expected_status, expected_output = snapshot_expected(state, limits, before)
        cases.append(run_buffer_case(program, export, name, (state, limits), before,
                                     expected_status, expected_output, shape_refusal=1))
    status_counts = Counter(str(row["observed_status"]) for row in cases)
    require(set(status_counts) == {"0", "1", "2", "3"}, "snapshot status coverage")
    output.mkdir(parents=True)
    controls_raw, cases_raw = json_bytes(controls), json_bytes(cases)
    write_checked(output / "evaluator-controls.json", controls_raw)
    write_checked(output / "cases.json", cases_raw)
    for name, raw in raw_inputs.items():
        require((root / name).read_bytes() == raw, "source changed during source model", ModelError)
    require(own_path.read_bytes() == own_raw, "model changed during its run", ModelError)
    report = {"schema": "heptakernel.mm-policy-source-model.v1", "status": "SOURCE_MODEL_CHECKS_PASS",
              "component": "disk-init-data-rlimit-snapshot", "source_root": str(root),
              "source_inputs": {name: identity(raw) for name, raw in raw_inputs.items()},
              "model": {"path": str(own_path), **identity(own_raw)}, "source_structure": program.structure,
              "evaluator_controls": {"cases": len(controls), "accepted": sum(row["kind"] == "accepted" for row in controls),
                                     "refused": sum(row["kind"] == "refused" for row in controls), **identity(controls_raw)},
              "component_export_source_model_calls": len(cases), "status_counts": dict(sorted(status_counts.items())),
              "case_receipt": identity(cases_raw),
              "complete_output_bytes_compared": sum(row["full_output_compared_bytes"] for row in cases),
              "readonly_bytes_compared": sum(row["readonly_compared_bytes"] for row in cases),
              "guard_bytes_compared": sum(row["guards_compared_bytes"] for row in cases),
              "largest_case_steps": max(row["source_model"]["steps"] for row in cases),
              "largest_case_depth": max(row["source_model"]["maximum_call_depth"] for row in cases),
              "all_input_and_model_bytes_reread": True, "source_model_only": True,
              "executions": {"native_subject_entries": 0, "native_compilers": 0, "linkers": 0,
                             "native_libraries_loaded": 0, "guest_runs": 0, "privileged_operations": 0},
              "host_python": {"version": sys.version, "executable": sys.executable},
              "limits": ["Results concern the explicit bounded source model and the enumerated inputs, not native behavior.",
                         "The model is not a compiler, a native VM transaction campaign, or a complete formal HIA semantics.",
                         "Readonly allocation stability and exclusive mutable ownership are caller preconditions; no real process identity or lifetime is authenticated.",
                         "The modeled byte stores are sequential Python bytearray updates; they do not establish atomic publication or hardware effects."]}
    require((output / "evaluator-controls.json").read_bytes() == controls_raw
            and (output / "cases.json").read_bytes() == cases_raw, "final output readback", ModelError)
    write_checked(output / "report.json", json_bytes(report))
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--snapshot-root", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    require(sys.flags.isolated == 1, "run Python with -I", ModelError)
    report = snapshot_campaign(args.snapshot_root, args.output)
    print(json.dumps({key: report[key] for key in ("status", "component", "component_export_source_model_calls",
                                                "status_counts", "largest_case_steps", "largest_case_depth", "executions")}, sort_keys=True))


if __name__ == "__main__":
    main()
