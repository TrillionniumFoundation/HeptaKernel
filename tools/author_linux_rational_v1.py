#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author the pinned LP64 rational function with a checked contiguous result view."""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

if sys.flags.optimize or not __debug__:
    raise SystemExit("Assertions are required")

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "src/linux_rational_v1.hepta"
ABI = ROOT / "compatibility/native-linux-rational-v1-abi.json"
LOCK = ROOT / "compatibility/native-linux-rational-v1-linux-source-lock.json"
LOCKED = "tests/linux_reference/rational_v1_locked"
EXPORT = "native_linux_rational_best_approximation64_v1"
EXPORTS = (EXPORT,)
VARIANTS = ("correct", "omit-first-semiconvergent", "tie-ge", "ignore-denominator-cap")
MASK64 = (1 << 64) - 1
MAX_VIEW_LENGTH = (1 << 63) - 1
HIA_BAD_SHAPE = (1 << 64) - 256
BAD_SHAPE = HIA_BAD_SHAPE
LINUX_COMMIT = "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
BASE_COMMIT = "36cf255956864e94c83a86ab95d6e43805e4794a"
PINS = (
    ("lib/math/rational.c", 3111, "d2c34e629ee1d246548dd84f276852e237e10a1b",
     "b81fc254d5f71ec9cfb5210a4a65c81f1a60b3a1357e365d0cd71aab5da09742"),
    ("include/linux/rational.h", 639, "33f5f5fc3e36c92ce63787d32d0479b758c7ff6a",
     "dc9c7169ba0712a44f5492a196ef0705f52c1a13b704222c06b26ba2c4c7c9bb"),
)
DIVIDER = "rational64_div_u64_v1"
DIVIDER_ORIGINAL_NAME = "lcm_div_u64_v1"
DIVIDER_SOURCE = {
    "repository": "TrillionniumFoundation/HeptaKernel",
    "commit": BASE_COMMIT,
    "path": "src/linux_lcm_v1.hepta",
    "bytes": 12355,
    "git_blob": "c7bc47060b5ddad3755ed037ff5b5e29271c920d",
    "sha256": "46b1e6791a81e85a30b2735881e161ee9f37ff04c036c20a81b011949c940995",
}
DIVIDER_ORIGINAL_BYTES = 1950
DIVIDER_ORIGINAL_SHA256 = "e13907012f03b3ed55ab1f82ed14df1f8c5f5c338f270dfefa90f84cdd8dac67"
DIVIDER_ORIGINAL = "fn lcm_div_u64_v1(value:u64,divisor:u64) -> (u64) effects(trap) entry(start)\nblock start(value:u64,divisor:u64)\n  bit_count:u64 = const() {\"value\":64}\n  initial_quotient:u64 = const() {\"value\":0}\n  initial_remainder:u64 = const() {\"value\":0}\n  jump loop(value,bit_count,initial_quotient,initial_remainder,divisor)\nblock loop(loop_value:u64,loop_index:u64,loop_quotient:u64,loop_remainder:u64,loop_divisor:u64)\n  zero:u64 = const() {\"value\":0}\n  more:bool = compare.gt(loop_index,zero)\n  branch more next_bit(loop_value,loop_index,loop_quotient,loop_remainder,loop_divisor) done(loop_quotient)\nblock next_bit(bit_value:u64,bit_index:u64,bit_quotient:u64,bit_remainder:u64,bit_divisor:u64)\n  one:u64 = const() {\"value\":1}\n  two:u64 = const() {\"value\":2}\n  next_index:u64 = int.sub.wrap(bit_index,one)\n  shifted_value:u64 = int.shr.checked(bit_value,next_index)\n  digit:u64 = bit.and(shifted_value,one)\n  doubled_remainder:u64 = int.mul.wrap(bit_remainder,two)\n  remainder_candidate:u64 = int.add.wrap(doubled_remainder,digit)\n  doubled_quotient:u64 = int.mul.wrap(bit_quotient,two)\n  takes_one:bool = compare.ge(remainder_candidate,bit_divisor)\n  branch takes_one subtract(bit_value,next_index,doubled_quotient,remainder_candidate,bit_divisor) keep(bit_value,next_index,doubled_quotient,remainder_candidate,bit_divisor)\nblock subtract(subtract_value:u64,subtract_index:u64,subtract_quotient:u64,subtract_remainder:u64,subtract_divisor:u64)\n  subtract_one:u64 = const() {\"value\":1}\n  advanced_quotient:u64 = int.add.wrap(subtract_quotient,subtract_one)\n  reduced_remainder:u64 = int.sub.wrap(subtract_remainder,subtract_divisor)\n  jump loop(subtract_value,subtract_index,advanced_quotient,reduced_remainder,subtract_divisor)\nblock keep(keep_value:u64,keep_index:u64,keep_quotient:u64,keep_remainder:u64,keep_divisor:u64)\n  jump loop(keep_value,keep_index,keep_quotient,keep_remainder,keep_divisor)\nblock done(done_quotient:u64)\n  ret(done_quotient)\nend\n"
IDENTIFIER = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
INTEGER_WIDTHS = {"u8": 8, "u32": 32, "u64": 64, "usize": 64}
VALUE_TYPES = set(INTEGER_WIDTHS) | {"bool", "mutbuf"}
ROOT_PARAMETERS = (("root", "mutbuf"), ("n", "u64"), ("d", "u64"),
                   ("max_n", "u64"), ("max_d", "u64"))
STATE = ("root", "n", "d", "max_n", "max_d", "n0", "d0", "n1", "d1")
BOUND = ("root", "max_n", "max_d", "n0", "d0", "n1", "d1", "dp", "a", "remainder")
LATE = ("root", "n0", "d0", "n1", "d1", "dp", "a", "remainder", "t")
SEMI = ("root", "n0", "d0", "n1", "d1", "t")


def git_blob(raw):
    return hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest()


def fixed_inputs():
    result = {}
    for path, size, blob, digest in PINS:
        raw = (ROOT / LOCKED / path).read_bytes()
        if len(raw) != size or git_blob(raw) != blob or hashlib.sha256(raw).hexdigest() != digest:
            raise ValueError("Pinned original differs: " + path)
        result[path] = raw
    return result


def renamed_divider():
    original = DIVIDER_ORIGINAL.encode("ascii")
    if len(original) != DIVIDER_ORIGINAL_BYTES or hashlib.sha256(original).hexdigest() != DIVIDER_ORIGINAL_SHA256:
        raise ValueError("The complete borrowed divider body differs")
    before = ("fn " + DIVIDER_ORIGINAL_NAME + "(").encode("ascii")
    after = ("fn " + DIVIDER + "(").encode("ascii")
    if original.count(before) != 1:
        raise ValueError("The borrowed divider declaration must be unique")
    renamed = original.replace(before, after, 1)
    if renamed.replace(after, before, 1) != original:
        raise ValueError("Divider copy changes more than its function name")
    return renamed


class Function:
    """Typed construction; all block-local operands and function-wide definitions are checked."""

    def __init__(self, name, parameters, effects):
        if IDENTIFIER.fullmatch(name) is None:
            raise ValueError("Invalid function name")
        parameters, effects = tuple(parameters), tuple(effects)
        if len(effects) != len(set(effects)) or not set(effects) <= {"write", "trap"}:
            raise ValueError("Invalid effect set")
        if any(IDENTIFIER.fullmatch(n) is None or t not in VALUE_TYPES for n, t in parameters):
            raise ValueError("Invalid parameter")
        self.name, self.parameters, self.effects = name, parameters, effects
        signature = ",".join(n + ":" + t for n, t in parameters)
        self.lines = [f"fn {name}({signature}) -> (u64) effects({','.join(effects)}) entry(start)"]
        self.definitions, self.blocks, self.local = set(), {}, {}
        self.edges, self.calls, self.operations = [], [], []
        self.terminators = {}
        self.current, self.terminated, self.finished = None, True, False
        self.instructions = 0

    def define(self, name, typ):
        if IDENTIFIER.fullmatch(name) is None or name in self.definitions or typ not in VALUE_TYPES:
            raise ValueError("Invalid or duplicate function-local definition: " + name)
        self.definitions.add(name)
        self.local[name] = typ

    def require(self, arguments, types=None):
        if self.current is None or self.terminated or self.finished:
            raise ValueError("Instruction outside an open block")
        actual = []
        for argument in arguments:
            if argument not in self.local:
                raise ValueError("Undefined block-local operand: " + argument)
            actual.append(self.local[argument])
        actual = tuple(actual)
        if types is not None and actual != tuple(types):
            raise ValueError("Operand type mismatch")
        return actual

    def block(self, name, parameters=()):
        if self.finished or not self.terminated or IDENTIFIER.fullmatch(name) is None or name in self.blocks:
            raise ValueError("Invalid block or unterminated predecessor")
        parameters = tuple(parameters)
        if name == "start" and parameters != self.parameters:
            raise ValueError("Entry parameters differ")
        self.local = {}
        for parameter, typ in parameters:
            self.define(parameter, typ)
        self.blocks[name] = tuple(typ for _, typ in parameters)
        self.current, self.terminated = name, False
        self.lines.append("block " + name + "(" + ",".join(n + ":" + t for n, t in parameters) + ")")

    def emit(self, name, typ, operation, arguments=(), attributes=None):
        arguments = tuple(arguments)
        actual = self.require(arguments)
        attrs = {} if attributes is None else attributes
        if type(attrs) is not dict:
            raise ValueError("Attributes must be an object")
        arithmetic = {"bit.and", "int.add.wrap", "int.sub.wrap", "int.mul.wrap",
                      "int.shl.checked", "int.shr.checked"}
        if operation == "const":
            if arguments or typ not in INTEGER_WIDTHS or set(attrs) != {"value"}:
                raise ValueError("Invalid constant form")
            value = attrs["value"]
            if type(value) is not int or not 0 <= value < (1 << INTEGER_WIDTHS[typ]):
                raise ValueError("Constant outside its type")
        elif operation in arithmetic:
            if actual != ("u64", "u64") or typ != "u64" or attrs:
                raise ValueError("Invalid arithmetic operands")
            if operation.endswith(".checked") and "trap" not in self.effects:
                raise ValueError("Checked arithmetic requires trap effect")
        elif operation in {"compare.eq", "compare.lt", "compare.gt", "compare.ge"}:
            if len(actual) != 2 or actual[0] != actual[1] or actual[0] not in INTEGER_WIDTHS or typ != "bool" or attrs:
                raise ValueError("Invalid comparison")
        elif operation == "int.cast":
            if len(actual) != 1 or actual[0] not in INTEGER_WIDTHS or typ not in INTEGER_WIDTHS or attrs != {"mode": "wrap"}:
                raise ValueError("Invalid integer conversion")
        elif operation == "buffer.len":
            if actual != ("mutbuf",) or typ != "usize" or attrs:
                raise ValueError("Invalid mutable-view length operation")
        elif operation == "call":
            if typ != "u64" or set(attrs) != {"function"} or type(attrs["function"]) is not str or IDENTIFIER.fullmatch(attrs["function"]) is None:
                raise ValueError("Invalid call")
            self.calls.append((attrs["function"], actual, typ))
        else:
            raise ValueError("Unsupported operation: " + operation)
        self.define(name, typ)
        line = f"  {name}:{typ} = {operation}({','.join(arguments)})"
        if attrs:
            line += " " + json.dumps(attrs, separators=(",", ":"), sort_keys=True)
        self.lines.append(line)
        self.operations.append((self.current, name, typ, operation, arguments, dict(attrs)))
        self.instructions += 1
        return name

    def const(self, name, value, typ="u64"):
        return self.emit(name, typ, "const", attributes={"value": value})

    def store(self, root, position, octet):
        self.require((root, position, octet), ("mutbuf", "usize", "u8"))
        if not {"write", "trap"} <= set(self.effects):
            raise ValueError("Byte store requires write and trap effects")
        self.lines.append(f"  _ = buffer.store({root},{position},{octet})")
        self.operations.append((self.current, None, None, "buffer.store", (root, position, octet), {}))
        self.instructions += 1

    def edge(self, target, arguments):
        arguments = tuple(arguments)
        if IDENTIFIER.fullmatch(target) is None:
            raise ValueError("Invalid target")
        types = self.require(arguments)
        self.edges.append((self.current, target, types))
        return target + "(" + ",".join(arguments) + ")"

    def jump(self, target, *arguments):
        self.lines.append("  jump " + self.edge(target, arguments))
        self.terminators[self.current] = ("jump", target, tuple(arguments))
        self.terminated = True
        self.instructions += 1

    def branch(self, condition, yes, yes_args, no, no_args):
        self.require((condition,), ("bool",))
        yes_text, no_text = self.edge(yes, yes_args), self.edge(no, no_args)
        self.lines.append(f"  branch {condition} {yes_text} {no_text}")
        self.terminators[self.current] = ("branch", condition, yes, tuple(yes_args), no, tuple(no_args))
        self.terminated = True
        self.instructions += 1

    def ret(self, value):
        self.require((value,), ("u64",))
        self.lines.append(f"  ret({value})")
        self.terminators[self.current] = ("ret", value)
        self.terminated = True
        self.instructions += 1

    def finish(self):
        if self.finished or not self.terminated or "start" not in self.blocks:
            raise ValueError("Incomplete or closed function")
        for _, target, types in self.edges:
            if self.blocks.get(target) != types:
                raise ValueError("Missing target or incorrect edge arguments: " + target)
        reachable, pending = set(), ["start"]
        while pending:
            block = pending.pop()
            if block in reachable:
                continue
            reachable.add(block)
            pending.extend(target for source, target, _ in self.edges if source == block)
        if reachable != set(self.blocks):
            raise ValueError("Unreachable declared block")
        self.lines.append("end")
        self.finished = True
        return self


def state_block(fn, label, fields):
    values = {field: label + "_" + field for field in fields}
    fn.block(label, tuple((values[field], "mutbuf" if field == "root" else "u64") for field in fields))
    return values


def arguments(values, fields, **replacements):
    return tuple(replacements[field] if field in replacements else values[field] for field in fields)


def build_entry():
    fn = Function(EXPORT, ROOT_PARAMETERS, ("write", "trap"))
    fn.block("start", ROOT_PARAMETERS)
    fn.emit("root_length", "usize", "buffer.len", ("root",))
    fn.const("minimum_extent", 16, "usize")
    fn.emit("too_short", "bool", "compare.lt", ("root_length", "minimum_extent"))
    fn.branch("too_short", "invalid", (), "shape_upper",
              ("root", "n", "d", "max_n", "max_d", "root_length"))
    upper_parameters = tuple(("upper_" + name, typ) for name, typ in ROOT_PARAMETERS) + (("upper_length", "usize"),)
    fn.block("shape_upper", upper_parameters)
    fn.const("maximum_extent", MAX_VIEW_LENGTH, "usize")
    fn.emit("too_long", "bool", "compare.gt", ("upper_length", "maximum_extent"))
    fn.branch("too_long", "invalid", (), "initialize",
              tuple("upper_" + name for name, _ in ROOT_PARAMETERS))
    initial = state_block(fn, "initialize", ("root", "n", "d", "max_n", "max_d"))
    fn.const("initial_zero", 0)
    fn.const("initial_one", 1)
    fn.jump("loop", initial["root"], initial["n"], initial["d"], initial["max_n"], initial["max_d"],
            "initial_zero", "initial_one", "initial_one", "initial_zero")
    loop = state_block(fn, "loop", STATE)
    fn.const("loop_zero", 0)
    fn.emit("loop_finished", "bool", "compare.eq", (loop["d"], "loop_zero"))
    fn.branch("loop_finished", "publish", (loop["root"], loop["n1"], loop["d1"]),
              "step", arguments(loop, STATE))
    step = state_block(fn, "step", STATE)
    fn.emit("step_quotient", "u64", "call", (step["n"], step["d"]), {"function": DIVIDER})
    fn.emit("step_whole", "u64", "int.mul.wrap", ("step_quotient", step["d"]))
    fn.emit("step_remainder", "u64", "int.sub.wrap", (step["n"], "step_whole"))
    fn.emit("step_n_product", "u64", "int.mul.wrap", ("step_quotient", step["n1"]))
    fn.emit("step_candidate_n", "u64", "int.add.wrap", (step["n0"], "step_n_product"))
    fn.emit("step_d_product", "u64", "int.mul.wrap", ("step_quotient", step["d1"]))
    fn.emit("step_candidate_d", "u64", "int.add.wrap", (step["d0"], "step_d_product"))
    fn.emit("numerator_exceeds", "bool", "compare.gt", ("step_candidate_n", step["max_n"]))
    bound_values = dict(step, dp=step["d"], a="step_quotient", remainder="step_remainder")
    bound_arguments = arguments(bound_values, BOUND)
    fn.branch("numerator_exceeds", "bounded", bound_arguments, "denominator",
              bound_arguments + ("step_candidate_n", "step_candidate_d"))
    denominator = state_block(fn, "denominator", BOUND + ("candidate_n", "candidate_d"))
    fn.emit("denominator_exceeds", "bool", "compare.gt",
            (denominator["candidate_d"], denominator["max_d"]))
    fn.branch("denominator_exceeds", "bounded", arguments(denominator, BOUND), "advance",
              arguments(denominator, BOUND + ("candidate_n", "candidate_d")))
    advance = state_block(fn, "advance", BOUND + ("candidate_n", "candidate_d"))
    fn.jump("loop", advance["root"], advance["dp"], advance["remainder"], advance["max_n"], advance["max_d"],
            advance["n1"], advance["d1"], advance["candidate_n"], advance["candidate_d"])
    bounded = state_block(fn, "bounded", BOUND)
    fn.const("bounded_zero", 0)
    fn.const("initial_limit", MASK64)
    fn.emit("denominator_is_zero", "bool", "compare.eq", (bounded["d1"], "bounded_zero"))
    fn.branch("denominator_is_zero", "numerator_limit", arguments(bounded, BOUND) + ("initial_limit",),
              "denominator_limit", arguments(bounded, BOUND))
    den_limit = state_block(fn, "denominator_limit", BOUND)
    fn.emit("denominator_room", "u64", "int.sub.wrap", (den_limit["max_d"], den_limit["d0"]))
    fn.emit("denominator_t", "u64", "call", ("denominator_room", den_limit["d1"]), {"function": DIVIDER})
    fn.jump("numerator_limit", *(arguments(den_limit, BOUND) + ("denominator_t",)))
    num_limit = state_block(fn, "numerator_limit", BOUND + ("t",))
    fn.const("numerator_zero", 0)
    fn.emit("numerator_is_zero", "bool", "compare.eq", (num_limit["n1"], "numerator_zero"))
    fn.branch("numerator_is_zero", "choose", arguments(num_limit, LATE),
              "numerator_divide", arguments(num_limit, BOUND + ("t",)))
    numerator = state_block(fn, "numerator_divide", BOUND + ("t",))
    fn.emit("numerator_room", "u64", "int.sub.wrap", (numerator["max_n"], numerator["n0"]))
    fn.emit("numerator_t", "u64", "call", ("numerator_room", numerator["n1"]), {"function": DIVIDER})
    fn.emit("numerator_smaller", "bool", "compare.lt", ("numerator_t", numerator["t"]))
    fn.branch("numerator_smaller", "choose", arguments(numerator, LATE, t="numerator_t"),
              "keep_limit", arguments(numerator, LATE))
    keep = state_block(fn, "keep_limit", LATE)
    fn.jump("choose", *arguments(keep, LATE))
    choice = state_block(fn, "choose", LATE)
    fn.const("first_zero", 0)
    fn.emit("is_first_semiconvergent", "bool", "compare.eq", (choice["d1"], "first_zero"))
    fn.branch("is_first_semiconvergent", "semiconvergent", arguments(choice, SEMI),
              "double_test", arguments(choice, LATE))
    double = state_block(fn, "double_test", LATE)
    fn.const("double_two", 2)
    fn.emit("wrapped_twice_t", "u64", "int.mul.wrap", (double["t"], "double_two"))
    fn.emit("twice_greater", "bool", "compare.gt", ("wrapped_twice_t", double["a"]))
    fn.branch("twice_greater", "semiconvergent", arguments(double, SEMI),
              "equal_test", arguments(double, LATE) + ("wrapped_twice_t",))
    equal = state_block(fn, "equal_test", LATE + ("twice",))
    fn.emit("twice_equal", "bool", "compare.eq", (equal["twice"], equal["a"]))
    cross_fields = ("root", "n0", "d0", "n1", "d1", "dp", "remainder", "t")
    fn.branch("twice_equal", "cross_product", arguments(equal, cross_fields),
              "publish", (equal["root"], equal["n1"], equal["d1"]))
    cross = state_block(fn, "cross_product", cross_fields)
    fn.emit("left_cross_product", "u64", "int.mul.wrap", (cross["d0"], cross["dp"]))
    fn.emit("right_cross_product", "u64", "int.mul.wrap", (cross["d1"], cross["remainder"]))
    fn.emit("tie_prefers_semiconvergent", "bool", "compare.gt", ("left_cross_product", "right_cross_product"))
    fn.branch("tie_prefers_semiconvergent", "semiconvergent", arguments(cross, SEMI),
              "publish", (cross["root"], cross["n1"], cross["d1"]))
    semi = state_block(fn, "semiconvergent", SEMI)
    fn.emit("semi_n_product", "u64", "int.mul.wrap", (semi["t"], semi["n1"]))
    fn.emit("semi_numerator", "u64", "int.add.wrap", (semi["n0"], "semi_n_product"))
    fn.emit("semi_d_product", "u64", "int.mul.wrap", (semi["t"], semi["d1"]))
    fn.emit("semi_denominator", "u64", "int.add.wrap", (semi["d0"], "semi_d_product"))
    fn.jump("publish", semi["root"], "semi_numerator", "semi_denominator")
    output = state_block(fn, "publish", ("root", "numerator", "denominator"))
    for field, base in (("numerator", 0), ("denominator", 8)):
        for octet in range(8):
            stem = "write_" + field + "_" + str(octet)
            fn.const(stem + "_offset", base + octet, "usize")
            fn.const(stem + "_shift", octet * 8)
            fn.emit(stem + "_shifted", "u64", "int.shr.checked", (output[field], stem + "_shift"))
            fn.emit(stem + "_byte", "u8", "int.cast", (stem + "_shifted",), {"mode": "wrap"})
            fn.store(output["root"], stem + "_offset", stem + "_byte")
    fn.const("success", 0)
    fn.ret("success")
    fn.block("invalid")
    fn.const("bad_shape", HIA_BAD_SHAPE)
    fn.ret("bad_shape")
    return fn.finish()


def split_arguments(text):
    if not text:
        return ()
    result = tuple(text.split(","))
    if any(IDENTIFIER.fullmatch(value) is None for value in result):
        raise ValueError("Malformed operand list")
    return result


def split_parameters(text):
    if not text:
        return ()
    result = []
    for token in text.split(","):
        pieces = token.split(":")
        if len(pieces) != 2 or IDENTIFIER.fullmatch(pieces[0]) is None or pieces[1] not in VALUE_TYPES:
            raise ValueError("Malformed parameter list")
        result.append(tuple(pieces))
    return tuple(result)


def unique_object(pairs):
    result = {}
    for name, value in pairs:
        if name in result:
            raise ValueError("Duplicate JSON attribute")
        result[name] = value
    return result


def parse_source(raw):
    if type(raw) is not bytes or not raw.endswith(b"\n") or b"\r" in raw:
        raise ValueError("Source must be canonical ASCII bytes ending in LF")
    lines = raw.decode("ascii").splitlines()
    header = ("hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf",
              "exports(" + ",".join(EXPORTS) + ")")
    if tuple(lines[:2]) != header:
        raise ValueError("Profile or export header differs")
    functions, current = [], None
    for line in lines[2:]:
        match = re.fullmatch(r"fn ([A-Za-z_][A-Za-z0-9_]*)\(([^)]*)\) -> \(u64\) effects\(([^)]*)\) entry\(start\)", line)
        if match:
            if current is not None:
                raise ValueError("Nested function")
            current = Function(match[1], split_parameters(match[2]), tuple(match[3].split(",")) if match[3] else ())
            continue
        if current is None:
            raise ValueError("Content outside a function")
        match = re.fullmatch(r"block ([A-Za-z_][A-Za-z0-9_]*)\(([^)]*)\)", line)
        if match:
            current.block(match[1], split_parameters(match[2]))
            continue
        match = re.fullmatch(r"  ([A-Za-z_][A-Za-z0-9_]*):(u64|u32|u8|usize|bool) = ([a-z.]+)\(([^)]*)\)(?: (\{.*\}))?", line)
        if match:
            attrs = json.loads(match[5], object_pairs_hook=unique_object) if match[5] else None
            current.emit(match[1], match[2], match[3], split_arguments(match[4]), attrs)
            continue
        match = re.fullmatch(r"  _ = buffer.store\(([^)]*)\)", line)
        if match:
            operands = split_arguments(match[1])
            if len(operands) != 3:
                raise ValueError("Wrong store arity")
            current.store(*operands)
            continue
        match = re.fullmatch(r"  jump ([A-Za-z_][A-Za-z0-9_]*)\(([^)]*)\)", line)
        if match:
            current.jump(match[1], *split_arguments(match[2]))
            continue
        match = re.fullmatch(r"  branch ([A-Za-z_][A-Za-z0-9_]*) ([A-Za-z_][A-Za-z0-9_]*)\(([^)]*)\) ([A-Za-z_][A-Za-z0-9_]*)\(([^)]*)\)", line)
        if match:
            current.branch(match[1], match[2], split_arguments(match[3]), match[4], split_arguments(match[5]))
            continue
        match = re.fullmatch(r"  ret\(([A-Za-z_][A-Za-z0-9_]*)\)", line)
        if match:
            current.ret(match[1])
            continue
        if line == "end":
            functions.append(current.finish())
            current = None
            continue
        raise ValueError("Unsupported or malformed wire line: " + line)
    if current is not None or len(functions) != 2:
        raise ValueError("Incomplete function set")
    by_name = {fn.name: fn for fn in functions}
    if len(by_name) != len(functions) or set(by_name) != {EXPORT, DIVIDER}:
        raise ValueError("Unexpected or duplicate functions")
    if by_name[EXPORT].parameters != ROOT_PARAMETERS or by_name[EXPORT].effects != ("write", "trap"):
        raise ValueError("Export signature or effects differ")
    if by_name[DIVIDER].parameters != (("value", "u64"), ("divisor", "u64")) or by_name[DIVIDER].effects != ("trap",):
        raise ValueError("Private divider signature or effects differ")
    for fn in functions:
        for name, operands, result in fn.calls:
            target = by_name.get(name)
            if target is None or operands != tuple(t for _, t in target.parameters) or result != "u64":
                raise ValueError("Missing or incorrectly typed internal call")
            if not set(target.effects) <= set(fn.effects):
                raise ValueError("Call effects exceed caller effects")
    def depth(name, active):
        if name in active:
            raise ValueError("Recursive call graph")
        return 1 + max((depth(target, active | {name}) for target, _, _ in by_name[name].calls), default=0)
    if depth(EXPORT, set()) != 2:
        raise ValueError("Unexpected call depth")
    reconstructed = ("\n".join(list(header) + [line for fn in functions for line in fn.lines]) + "\n").encode("ascii")
    if reconstructed != raw:
        raise ValueError("Noncanonical or incomplete source reconstruction")
    copied = ("\n".join(by_name[DIVIDER].lines) + "\n").encode("ascii")
    if copied != renamed_divider():
        raise ValueError("Borrowed private divider differs after the name-only copy")
    return functions


def verify_memory_and_division_contract(functions):
    by_name = {fn.name: fn for fn in functions}
    fn, divider = by_name[EXPORT], by_name[DIVIDER]
    reconstructed = ("\n".join(
        ["hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf",
         "exports(" + ",".join(EXPORTS) + ")"] +
        [line for function in functions for line in function.lines]) + "\n").encode("ascii")
    if reconstructed not in tuple(wire_template(variant) for variant in VARIANTS):
        raise ValueError("Complete source is not the correct template or an exact permitted one-site variant")
    operations = {name: (block, typ, op, operands, attrs)
                  for block, name, typ, op, operands, attrs in fn.operations if name is not None}
    expected_operations = {
        "root_length": ("start", "usize", "buffer.len", ("root",), {}),
        "minimum_extent": ("start", "usize", "const", (), {"value": 16}),
        "too_short": ("start", "bool", "compare.lt", ("root_length", "minimum_extent"), {}),
        "maximum_extent": ("shape_upper", "usize", "const", (), {"value": MAX_VIEW_LENGTH}),
        "too_long": ("shape_upper", "bool", "compare.gt", ("upper_length", "maximum_extent"), {}),
        "bad_shape": ("invalid", "u64", "const", (), {"value": HIA_BAD_SHAPE}),
        "success": ("publish", "u64", "const", (), {"value": 0}),
        "loop_zero": ("loop", "u64", "const", (), {"value": 0}),
        "loop_finished": ("loop", "bool", "compare.eq", ("loop_d", "loop_zero"), {}),
        "bounded_zero": ("bounded", "u64", "const", (), {"value": 0}),
        "denominator_is_zero": ("bounded", "bool", "compare.eq", ("bounded_d1", "bounded_zero"), {}),
        "numerator_zero": ("numerator_limit", "u64", "const", (), {"value": 0}),
        "numerator_is_zero": ("numerator_limit", "bool", "compare.eq", ("numerator_limit_n1", "numerator_zero"), {}),
        "step_quotient": ("step", "u64", "call", ("step_n", "step_d"), {"function": DIVIDER}),
        "denominator_t": ("denominator_limit", "u64", "call", ("denominator_room", "denominator_limit_d1"), {"function": DIVIDER}),
        "numerator_t": ("numerator_divide", "u64", "call", ("numerator_room", "numerator_divide_n1"), {"function": DIVIDER}),
        "step_whole": ("step", "u64", "int.mul.wrap", ("step_quotient", "step_d"), {}),
        "step_remainder": ("step", "u64", "int.sub.wrap", ("step_n", "step_whole"), {}),
        "double_two": ("double_test", "u64", "const", (), {"value": 2}),
        "wrapped_twice_t": ("double_test", "u64", "int.mul.wrap", ("double_test_t", "double_two"), {}),
    }
    for name, expected in expected_operations.items():
        if operations.get(name) != expected:
            raise ValueError("Boundary or nonzero-divisor contract differs: " + name)
    expected_terminators = {
        "start": ("branch", "too_short", "invalid", (), "shape_upper",
                  ("root", "n", "d", "max_n", "max_d", "root_length")),
        "shape_upper": ("branch", "too_long", "invalid", (), "initialize",
                        ("upper_root", "upper_n", "upper_d", "upper_max_n", "upper_max_d")),
        "loop": ("branch", "loop_finished", "publish", ("loop_root", "loop_n1", "loop_d1"),
                 "step", tuple("loop_" + field for field in STATE)),
        "bounded": ("branch", "denominator_is_zero", "numerator_limit",
                    tuple("bounded_" + field for field in BOUND) + ("initial_limit",),
                    "denominator_limit", tuple("bounded_" + field for field in BOUND)),
        "numerator_limit": ("branch", "numerator_is_zero", "choose",
                           tuple("numerator_limit_" + field for field in LATE),
                           "numerator_divide", tuple("numerator_limit_" + field for field in BOUND + ("t",))),
        "invalid": ("ret", "bad_shape"),
        "publish": ("ret", "success"),
    }
    for block, expected in expected_terminators.items():
        if fn.terminators.get(block) != expected:
            raise ValueError("Refusal or guarded-divider edge differs: " + block)
    if len(fn.calls) != 3 or divider.calls:
        raise ValueError("Unexpected internal call sites")
    if any(op.startswith("buffer.") for _, _, _, op, _, _ in divider.operations):
        raise ValueError("Private divider must not access buffers")
    lengths = [op for op in fn.operations if op[3] == "buffer.len"]
    stores = [op for op in fn.operations if op[3] == "buffer.store"]
    if len(lengths) != 1 or len(stores) != 16 or any(op[0] != "publish" for op in stores):
        raise ValueError("Unexpected buffer effects")
    expected_stores = []
    for field, base in (("numerator", 0), ("denominator", 8)):
        for octet in range(8):
            stem = "write_" + field + "_" + str(octet)
            expected = {
                stem + "_offset": ("publish", "usize", "const", (), {"value": base + octet}),
                stem + "_shift": ("publish", "u64", "const", (), {"value": octet * 8}),
                stem + "_shifted": ("publish", "u64", "int.shr.checked",
                                   ("publish_" + field, stem + "_shift"), {}),
                stem + "_byte": ("publish", "u8", "int.cast", (stem + "_shifted",), {"mode": "wrap"}),
            }
            for name, operation in expected.items():
                if operations.get(name) != operation:
                    raise ValueError("Little-endian byte writer differs: " + name)
            expected_stores.append(("publish", None, None, "buffer.store",
                                    ("publish_root", stem + "_offset", stem + "_byte"), {}))
    if stores != expected_stores:
        raise ValueError("Byte store order or output positions differ")
    nodes = set(fn.blocks)
    predecessors = {node: set() for node in nodes}
    for predecessor, target, _ in fn.edges:
        predecessors[target].add(predecessor)
    dominators = {node: ({"start"} if node == "start" else set(nodes)) for node in nodes}
    changed = True
    while changed:
        changed = False
        for node in nodes - {"start"}:
            required = {node} | set.intersection(*(dominators[p] for p in predecessors[node]))
            if required != dominators[node]:
                dominators[node] = required
                changed = True
    if not {"start", "shape_upper", "initialize"} <= dominators["publish"]:
        raise ValueError("Shape admission does not dominate every target store")
    return {
        "target_buffer_loads": 0,
        "target_buffer_store_instructions": 16,
        "target_store_offsets": list(range(16)),
        "view_length_operations": 1,
        "shape_admission_dominates_stores": True,
        "invalid_shape_returns_without_target_access": True,
        "positive_divisor_call_sites": ["step", "denominator_limit", "numerator_divide"],
        "borrowed_divider_name_only_copy": True,
    }


def validate(raw):
    functions = parse_source(raw)
    memory = verify_memory_and_division_contract(functions)
    return functions, memory


MUTATIONS = {
    "omit-first-semiconvergent": (
        "  is_first_semiconvergent:bool = compare.eq(choose_d1,first_zero)",
        "  is_first_semiconvergent:bool = compare.gt(choose_d1,choose_d1)",
    ),
    "tie-ge": (
        "  tie_prefers_semiconvergent:bool = compare.gt(left_cross_product,right_cross_product)",
        "  tie_prefers_semiconvergent:bool = compare.ge(left_cross_product,right_cross_product)",
    ),
    "ignore-denominator-cap": (
        "  denominator_exceeds:bool = compare.gt(denominator_candidate_d,denominator_max_d)",
        "  denominator_exceeds:bool = compare.gt(denominator_candidate_d,denominator_candidate_d)",
    ),
}


def wire_template(variant="correct"):
    """Complete allowed source; every block signature, edge and argument is bound."""
    if variant not in VARIANTS:
        raise ValueError("Unknown qualification variant")
    entry = build_entry()
    prefix = ("\n".join(["hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf",
                         "exports(" + ",".join(EXPORTS) + ")"] + entry.lines) + "\n").encode("ascii")
    raw = prefix + renamed_divider()
    if variant != "correct":
        before, after = (value.encode("ascii") for value in MUTATIONS[variant])
        if raw.count(before) != 1:
            raise ValueError("Mutation must have exactly one instruction site")
        changed = raw.replace(before, after, 1)
        if len(changed.splitlines()) != len(raw.splitlines()) or sum(a != b for a, b in zip(raw.splitlines(), changed.splitlines())) != 1:
            raise ValueError("Mutation must change exactly one line")
        raw = changed
    return raw


def generate(variant="correct"):
    fixed_inputs()
    raw = wire_template(variant)
    validate(raw)
    return raw


def source_lock():
    originals = fixed_inputs()
    files = [{"upstream_path": path, "local_path": LOCKED + "/" + path,
              "bytes": size, "sha256": hashlib.sha256(originals[path]).hexdigest(),
              "git_blob": blob,
              "url": f"https://github.com/gregkh/linux/blob/{LINUX_COMMIT}/{path}"}
             for path, size, blob, _ in PINS]
    return {
        "schema": "heptakernel.linux-rational-source-lock.v1",
        "repository": "gregkh/linux", "commit": LINUX_COMMIT,
        "version": "7.3.4", "tag": "v7.3.4",
        "reference_originals": ["lib/math/rational.c"],
        "compiled_originals": [], "files": files,
        "original_source_modifications": [],
        "borrowed_hia_divider": {
            "source": DIVIDER_SOURCE,
            "original_function": DIVIDER_ORIGINAL_NAME,
            "copied_function": DIVIDER,
            "original_function_bytes": DIVIDER_ORIGINAL_BYTES,
            "original_function_sha256": DIVIDER_ORIGINAL_SHA256,
            "copied_function_bytes": len(renamed_divider()),
            "copied_function_sha256": hashlib.sha256(renamed_divider()).hexdigest(),
            "change": "Only the function declaration name changes; the complete remaining bytes are identical.",
        },
        "host_environment_required": {"CHAR_BIT": 8, "unsigned_long_bits": 64, "u64_bits": 64},
        "host_wrapper": None, "host_shims": [],
        "future_wrapper_contract": "Preserve all four raw u64 scalars in an LP64 reference call, use two valid distinct unsigned-long local outputs, and serialize numerator and denominator as two little-endian u64 words. Arbitrary original output-pointer aliasing is outside this contiguous numeric ABI.",
        "stage": "source_only", "compiler_calls": 0, "native_calls": 0, "guest_calls": 0,
    }


def contract(raw):
    functions, memory = validate(raw)
    by_name = {fn.name: fn for fn in functions}
    entry = by_name[EXPORT]
    return {
        "schema": "heptakernel.native-linux-rational-abi.v1",
        "source": str(SOURCE.relative_to(ROOT)),
        "source_sha256": hashlib.sha256(raw).hexdigest(),
        "profile": "hepta.hia.program.disjoint.v1",
        "exports": {EXPORT: {"parameters": [7, 1, 1, 1, 1], "effects": 12}},
        "arguments": ["root:mutbuf", "n:u64", "d:u64", "max_n:u64", "max_d:u64"],
        "register_words": 6, "buffer_arguments": 1,
        "selected_unsigned_long_bits": 64,
        "scalar_input_domain": "All four complete u64 words, including zeros and UINT64_MAX; no high-word projection.",
        "result": "u64 status; zero on a valid view and HIA_BAD_SHAPE on a rejected view",
        "success_status": 0, "HIA_BAD_SHAPE": HIA_BAD_SHAPE,
        "view_shape": {"minimum_length": 16, "maximum_length": MAX_VIEW_LENGTH,
                       "length_type": "usize", "reject_before_target_access": True,
                       "invalid_view_root_unchanged": True, "alignment": 1},
        "output": {"prefix_bytes": 16, "suffix_unchanged": True,
                   "fields": [{"name": "numerator", "offset": 0, "bytes": 8, "encoding": "u64le"},
                              {"name": "denominator", "offset": 8, "bytes": 8, "encoding": "u64le"}]},
        "arithmetic": "Every original unsigned-long expression retains u64 wrap semantics, including 2u*t. Quotient uses the unchanged positive-divisor 64-round helper; remainder is n-q*d with q*d<=n. The full input domain is not replaced by an ideal nearest-fraction optimizer.",
        "original_numeric_boundaries": {
            "given_denominator_zero": [1, 0],
            "positive_given_denominator_and_zero_max_denominator": "(max_numerator,1)",
            "zero_numerator_positive_denominator_and_positive_max_denominator": [0, 1],
            "wrap_witness_inputs": [1, MASK64, 1, 1 << 63],
            "wrap_witness_result": [0, 1],
        },
        "executed_bounds": {
            "euclidean_updates": 128,
            "division_rounds_per_call": 64,
            "maximum_divider_calls": 130,
            "maximum_call_depth": 2,
            "private_divider_instruction_bound": 1096,
            "private_divider_block_bound": 195,
            "conservative_total_instruction_bound": 129 * entry.instructions + 130 * 1096,
            "conservative_total_block_bound": 129 * len(entry.blocks) + 130 * 195,
            "formula": "129 complete entry-CFG instruction/block counts plus 130 complete positive-divisor helper executions; intentionally conservative.",
            "termination_argument": "Without early exit d becomes n%d. Every two Euclidean updates reduce nonzero d by more than half, so a u64 d reaches zero within 128 updates.",
        },
        "private_divider_prefix_invariant": "After k processed bits, prefix=q*divisor+r, 0<=r<divisor and r<2^k. Before each of 64 shifts k<64, so 2*r+digit fits u64 even for full-width divisors.",
        "borrowed_divider": source_lock()["borrowed_hia_divider"],
        "source_counts": {"functions": len(functions),
                          "blocks": sum(len(fn.blocks) for fn in functions),
                          "instructions": sum(fn.instructions for fn in functions)},
        "memory_contract_checks": memory,
        "external_imports": 0,
        "qualification_variants": list(VARIANTS[1:]),
        "reference": {"repository": "gregkh/linux", "commit": LINUX_COMMIT,
                      "paths": [path for path, _, _, _ in PINS],
                      "lock": str(LOCK.relative_to(ROOT))},
        "qualification_stage": "source_only",
        "compiler_calls": 0, "native_calls": 0, "guest_calls": 0,
        "default_runtime_adopted": False, "full_linux_acceptance": "HOLD",
        "scope": "Ordinary LP64 numeric result-pair ABI on an owned contiguous byte view. Arbitrary original output-pointer aliasing, native 32-bit unsigned-long behavior, kernel callers, device integration and complete Linux acceptance are not qualified by this source increment.",
    }


def guard_bypass_mutations(raw):
    """Typed negative sources that bypass guards through edges or phi bindings."""
    lines = raw.decode("ascii").splitlines()
    def one(prefix):
        matches = [line for line in lines if line.startswith(prefix)]
        if len(matches) != 1:
            raise ValueError("Guard regression site is not unique: " + prefix)
        return matches[0]
    def swap_parameters(line, first, second):
        marker = "__guard_parameter_swap__"
        if line.count(first) != 1 or line.count(second) != 1 or marker in line:
            raise ValueError("Guard regression parameter swap is not unique")
        return line.replace(first, marker, 1).replace(second, first, 1).replace(marker, second, 1)
    initial = one("  jump loop(initialize_root,")
    advance = one("  jump loop(advance_root,")
    numerator_cap = one("  branch numerator_exceeds ")
    denominator_cap = one("  branch denominator_exceeds ")
    denominator_exit = one("  jump numerator_limit(denominator_limit_root,")
    step = one("block step(")
    denominator = one("block denominator_limit(")
    numerator = one("block numerator_divide(")
    return [
        ("guard-bypass-initialize-to-step", initial, initial.replace("jump loop(", "jump step(", 1)),
        ("guard-bypass-advance-to-step", advance, advance.replace("jump loop(", "jump step(", 1)),
        ("guard-bypass-numerator-cap-to-denominator-divide", numerator_cap,
         numerator_cap.replace(" bounded(", " denominator_limit(", 1)),
        ("guard-bypass-denominator-cap-to-denominator-divide", denominator_cap,
         denominator_cap.replace(" bounded(", " denominator_limit(", 1)),
        ("guard-bypass-denominator-result-to-numerator-divide", denominator_exit,
         denominator_exit.replace("jump numerator_limit(", "jump numerator_divide(", 1)),
        ("guard-parameter-swap-step-divisor", step,
         swap_parameters(step, "step_n:u64", "step_d:u64")),
        ("guard-parameter-swap-denominator-divisor", denominator,
         swap_parameters(denominator, "denominator_limit_n0:u64", "denominator_limit_d1:u64")),
        ("guard-parameter-swap-numerator-divisor", numerator,
         swap_parameters(numerator, "numerator_divide_n1:u64", "numerator_divide_d1:u64")),
    ]


def selfcheck(raw):
    functions, memory = validate(raw)
    variants = {variant: generate(variant) for variant in VARIANTS}
    hashes = {variant: hashlib.sha256(value).hexdigest() for variant, value in variants.items()}
    if len(set(hashes.values())) != len(VARIANTS):
        raise ValueError("Qualification variants have duplicate bytes")
    for variant in VARIANTS[1:]:
        variant_lines, original_lines = variants[variant].splitlines(), raw.splitlines()
        if len(variant_lines) != len(original_lines) or sum(a != b for a, b in zip(variant_lines, original_lines)) != 1:
            raise ValueError("Incorrect qualification variant changed more than one line")
    call_line = '  step_quotient:u64 = call(step_n,step_d) {"function":"' + DIVIDER + '"}'
    failures = [
        ("duplicate-function-wide-value",
         '  maximum_extent:usize = const() {"value":9223372036854775807}',
         '  minimum_extent:usize = const() {"value":9223372036854775807}'),
        ("undefined-operand", call_line, call_line.replace("step_n,step_d", "missing_n,step_d")),
        ("wrong-call-argument-type", call_line, call_line.replace("step_n,step_d", "step_root,step_d")),
        ("unknown-callee", call_line, call_line.replace(DIVIDER, "missing_divider")),
        ("wrong-edge-arity",
         "  branch too_short invalid() shape_upper(root,n,d,max_n,max_d,root_length)",
         "  branch too_short invalid(root) shape_upper(root,n,d,max_n,max_d,root_length)"),
        ("wrong-store-value-type",
         "  _ = buffer.store(publish_root,write_numerator_0_offset,write_numerator_0_byte)",
         "  _ = buffer.store(publish_root,write_numerator_0_offset,publish_numerator)"),
        ("missing-trap-effect", "effects(write,trap)", "effects(write)"),
        ("missing-terminator", "  ret(bad_shape)\n", ""),
        ("borrowed-divider-modified",
         '  bit_count:u64 = const() {"value":64}',
         '  bit_count:u64 = const() {"value":63}'),
        ("short-view-admission-changed",
         '  minimum_extent:usize = const() {"value":16}',
         '  minimum_extent:usize = const() {"value":15}'),
        ("zero-divisor-guard-changed",
         "  loop_finished:bool = compare.eq(loop_d,loop_zero)",
         "  loop_finished:bool = compare.gt(loop_d,loop_zero)"),
        ("target-read-introduced",
         "  root_length:usize = buffer.len(root)",
         "  root_length:usize = buffer.load(root)"),
    ]
    failures.extend(guard_bypass_mutations(raw))
    controls = []
    for name, before_text, after_text in failures:
        before, after = before_text.encode("ascii"), after_text.encode("ascii")
        if raw.count(before) != 1:
            raise ValueError("Structural negative control no longer identifies one site: " + name)
        corrupted = raw.replace(before, after, 1)
        try:
            validate(corrupted)
        except ValueError as error:
            controls.append({"name": name, "status": "REJECTED", "reason": str(error)})
        else:
            raise ValueError("Structural negative control was accepted: " + name)
    return {
        "pinned_originals_verified": len(PINS),
        "borrowed_divider_original_bytes": DIVIDER_ORIGINAL_BYTES,
        "borrowed_divider_original_sha256": DIVIDER_ORIGINAL_SHA256,
        "borrowed_divider_name_only_inverse": True,
        "variant_sha256": hashes,
        "all_native_variants_typechecked": True,
        "native_variant_instruction_lines_changed": {name: 1 for name in VARIANTS[1:]},
        "structural_controls": controls,
        "memory_and_division_contract": memory,
        "functions": [{"name": fn.name, "blocks": len(fn.blocks),
                       "ssa_definitions": len(fn.definitions), "instructions": fn.instructions,
                       "typed_block_edges": len(fn.edges), "typed_internal_calls": len(fn.calls),
                       "function_wide_definitions_unique": True,
                       "all_operands_block_local_and_typed": True} for fn in functions],
        "declared_native_witnesses": [
            {"variant": "omit-first-semiconvergent", "arguments": [3, 1, 1, 1],
             "correct": [1, 1], "wrong": [1, 0]},
            {"variant": "tie-ge", "arguments": [3, 2, 2, 1],
             "correct": [1, 1], "wrong": [2, 1]},
            {"variant": "ignore-denominator-cap", "arguments": [5, 3, 100, 1],
             "correct": [2, 1], "wrong": [5, 3]},
        ],
        "declared_witnesses_executed_here": False,
        "complete_source_template_membership_checked": True,
        "guard_bypass_controls": 8,
        "checks_execute_hia_or_original_c": False,
        "numeric_model_calls": 0,
    }


def canonical_json(value):
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode("utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()
    if args.write == args.check:
        raise ValueError("Choose exactly one of --write and --check")
    if args.report.exists():
        raise ValueError("A fresh report path is required")
    raw = generate()
    evidence = selfcheck(raw)
    abi, lock = canonical_json(contract(raw)), canonical_json(source_lock())
    outputs = ((SOURCE, raw), (ABI, abi), (LOCK, lock))
    if args.write:
        if any(path.exists() for path, _ in outputs):
            raise ValueError("All generated destinations must be absent before --write")
        for path, data in outputs:
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("xb") as stream:
                stream.write(data)
    if any(path.read_bytes() != data for path, data in outputs):
        raise ValueError("Source, canonical ABI or original-source lock differs")
    result = {
        "schema": "heptakernel.linux-rational-author.v1", "status": "PASS",
        "base_commit": BASE_COMMIT, "source_bytes": len(raw),
        "source_sha256": hashlib.sha256(raw).hexdigest(), "source_git_blob": git_blob(raw),
        "abi_bytes": len(abi), "abi_sha256": hashlib.sha256(abi).hexdigest(),
        "lock_bytes": len(lock), "lock_sha256": hashlib.sha256(lock).hexdigest(),
        "author_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        "exports": list(EXPORTS), "static_checks": evidence,
        "compiler_calls": 0, "native_calls": 0, "guest_calls": 0,
        "default_runtime_adopted": False, "full_linux_acceptance": "HOLD",
    }
    args.report.parent.mkdir(parents=True, exist_ok=True)
    with args.report.open("xb") as stream:
        stream.write(canonical_json(result))
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
