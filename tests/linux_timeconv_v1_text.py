# SPDX-License-Identifier: LGPL-2.0-or-later
"""Restricted typed source interpreter for the new timeconv HIA text.

These observations are Python source-VM results, never native HIA, original-C,
machine-code, decoder, guest, compiler or kernel-integration evidence.
"""
from __future__ import annotations

import json
import re

MASKS = {"u8": (1 << 8) - 1, "u64": (1 << 64) - 1, "usize": (1 << 64) - 1}
ENTRY = "native_linux_time64_to_tm_v1"


class SourceError(ValueError):
    pass


class View:
    def __init__(self, owner, offset, length):
        if type(offset) is not int or type(length) is not int or offset < 0 or not 0 <= length <= MASKS["usize"]:
            raise SourceError("Invalid view metadata")
        if owner is not None and (type(owner) is not bytearray or offset + length > len(owner)):
            raise SourceError("View exceeds the captured actual owner")
        self.owner, self.offset, self.length = owner, offset, length


def parameters(raw):
    if not raw:
        return []
    result = []
    for item in raw.split(","):
        match = re.fullmatch(r"(\w+):(u64|usize|u8|bool|mutbuf)", item)
        if not match:
            raise SourceError("Invalid typed parameter")
        result.append((match[1], match[2]))
    if len({name for name, _ in result}) != len(result):
        raise SourceError("Duplicate parameter")
    return result


def validate(kind, value):
    if kind == "bool":
        if type(value) is not bool:
            raise SourceError("Expected exact bool")
    elif kind == "mutbuf":
        if type(value) is not View:
            raise SourceError("Expected captured mutable view")
    elif kind in MASKS:
        if type(value) is not int or not 0 <= value <= MASKS[kind]:
            raise SourceError("Scalar outside its declared width")
    else:
        raise SourceError("Unknown HIA value type")
    return value


def parse(source):
    lines = source.splitlines()
    if lines[:2] != [
        "hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf",
        "exports(" + ENTRY + ")",
    ]:
        raise SourceError("Unexpected HIA header")
    functions, function, block = {}, None, None
    for line in lines[2:]:
        if line.startswith("fn "):
            match = re.fullmatch(r"fn (\w+)\((.*?)\) -> \((.*?)\) effects\((.*?)\) entry\((\w+)\)", line)
            if function is not None or not match or match[1] in functions:
                raise SourceError("Invalid function declaration")
            if match[3] not in ("", "u64"):
                raise SourceError("Unexpected function return type")
            function = {
                "parameters": parameters(match[2]), "result": match[3],
                "effects": set(filter(None, match[4].split(","))),
                "entry": match[5], "blocks": {},
            }
            functions[match[1]] = function
            block = None
        elif line.startswith("block "):
            match = re.fullmatch(r"block (\w+)\((.*?)\)", line)
            if function is None or not match or match[1] in function["blocks"]:
                raise SourceError("Invalid block declaration")
            block = {"parameters": parameters(match[2]), "instructions": []}
            function["blocks"][match[1]] = block
        elif line == "end":
            if function is None or block is None:
                raise SourceError("Unbalanced function terminator")
            function, block = None, None
        elif line.startswith("  ") and block is not None:
            block["instructions"].append(line.strip())
        else:
            raise SourceError("Unexpected source text")
    if function is not None or ENTRY not in functions:
        raise SourceError("Incomplete source")
    for value in functions.values():
        if value["entry"] not in value["blocks"] or value["parameters"] != value["blocks"][value["entry"]]["parameters"]:
            raise SourceError("Function entry does not preserve exact parameters")
    return functions


class Program:
    def __init__(self, source):
        self.functions = parse(source)

    @staticmethod
    def _arguments(raw, environment):
        names = [] if not raw else raw.split(",")
        if any(name not in environment for name in names):
            raise SourceError("Argument used outside this block")
        return [environment[name] for name in names]

    def _edge(self, raw, environment, function):
        match = re.fullmatch(r"(\w+)\((.*?)\)", raw)
        if not match or match[1] not in function["blocks"]:
            raise SourceError("Unknown edge destination")
        return match[1], self._arguments(match[2], environment)

    def _tick(self, context):
        context["steps"] += 1
        if context["steps"] > context["fuel"]:
            raise SourceError("Source-VM instruction fuel exhausted")

    def _run(self, name, values, context, depth):
        if depth > 16 or name not in self.functions:
            raise SourceError("Unknown or excessively nested helper")
        function = self.functions[name]
        if [kind for kind, _ in values] != [kind for _, kind in function["parameters"]]:
            raise SourceError("Function call parameter types differ")
        context["calls"] += 1
        label = function["entry"]
        while True:
            block = function["blocks"][label]
            if [kind for kind, _ in values] != [kind for _, kind in block["parameters"]]:
                raise SourceError("Block edge parameter types differ")
            environment = {}
            for (parameter, kind), (_, value) in zip(block["parameters"], values, strict=True):
                environment[parameter] = (kind, validate(kind, value))
            transferred = False
            for index, line in enumerate(block["instructions"]):
                self._tick(context)
                if line.startswith("ret(") and line.endswith(")"):
                    if index != len(block["instructions"]) - 1:
                        raise SourceError("Instruction after return")
                    returned = self._arguments(line[4:-1], environment)
                    expected = [] if not function["result"] else [function["result"]]
                    if [kind for kind, _ in returned] != expected:
                        raise SourceError("Incorrect return type")
                    return None if not returned else returned[0]
                if line.startswith("jump ") or line.startswith("branch "):
                    if index != len(block["instructions"]) - 1:
                        raise SourceError("Instruction after control-flow edge")
                    if line.startswith("jump "):
                        successor = line[5:]
                    else:
                        condition, yes, no = line[7:].split(" ")
                        if condition not in environment or environment[condition][0] != "bool":
                            raise SourceError("Branch requires typed bool")
                        successor = yes if validate("bool", environment[condition][1]) else no
                    label, values = self._edge(successor, environment, function)
                    transferred = True
                    break
                match = re.fullmatch(r"(?:(\w+):(\w+)|(_)) = ([\w.]+)\((.*?)\)(?: (\{.*\}))?", line)
                if not match:
                    raise SourceError("Invalid typed instruction")
                destination, kind, discard, operation, argument_text, attributes_text = match.groups()
                if destination in environment:
                    raise SourceError("Duplicate block-local SSA value")
                operands = self._arguments(argument_text, environment)
                attributes = json.loads(attributes_text) if attributes_text else {}
                value = self._operation(operation, operands, attributes, kind, context, function, depth)
                if discard:
                    if value is not None:
                        raise SourceError("Discarded nonvoid result")
                else:
                    if value is None or value[0] != kind:
                        raise SourceError("Instruction result type mismatch")
                    environment[destination] = (kind, validate(kind, value[1]))
            if not transferred:
                raise SourceError("Block has no terminal edge")


    def _operation(self, operation, operands, attributes, kind, context, function, depth):
        types = [tag for tag, _ in operands]
        args = [value for _, value in operands]
        if operation == "const":
            if operands or set(attributes) != {"value"}:
                raise SourceError("Invalid constant")
            return kind, validate(kind, attributes["value"])
        if operation == "call":
            target = attributes.get("function")
            if set(attributes) != {"function"} or target not in self.functions:
                raise SourceError("Unknown source helper")
            if not self.functions[target]["effects"] <= function["effects"]:
                raise SourceError("Helper effect not declared")
            return self._run(target, operands, context, depth + 1)
        if attributes and operation != "int.cast":
            raise SourceError("Unexpected instruction attributes")
        if operation == "buffer.len":
            if types != ["mutbuf"] or kind != "usize":
                raise SourceError("Invalid buffer length signature")
            return "usize", args[0].length
        if operation == "buffer.store":
            if types != ["mutbuf", "usize", "u8"] or kind is not None or "write" not in function["effects"]:
                raise SourceError("Invalid byte-store signature or effect")
            view, offset, value = args
            if view.owner is None or not 0 <= offset < view.length:
                raise SourceError("Byte store outside a real captured view")
            view.owner[view.offset + offset] = validate("u8", value)
            context["stores"].append({"owner_offset": view.offset + offset, "value": value})
            return None
        if operation == "int.cast":
            if (len(types) != 1 or types[0] not in MASKS or kind not in MASKS or
                    attributes != {"mode": "wrap"}):
                raise SourceError("Unsupported cast")
            return kind, args[0] & MASKS[kind]
        if operation == "bool.and":
            if types != ["bool", "bool"] or kind != "bool":
                raise SourceError("Boolean operation needs exact booleans")
            return "bool", args[0] and args[1]
        if operation.startswith("compare."):
            if len(types) != 2 or types[0] != types[1] or types[0] not in MASKS or kind != "bool":
                raise SourceError("Unsigned comparison type mismatch")
            left, right = args
            name = operation.removeprefix("compare.")
            if name == "ge":
                value = left >= right
            elif name == "le":
                value = left <= right
            elif name == "gt":
                value = left > right
            elif name == "eq":
                value = left == right
            elif name == "ne":
                value = left != right
            else:
                raise SourceError("Unsupported comparison")
            return "bool", value
        if len(types) != 2 or types != [kind, kind] or kind not in MASKS:
            raise SourceError("Binary integer type mismatch")
        left, right = args
        if operation == "int.add.wrap":
            value = left + right
        elif operation == "int.sub.wrap":
            value = left - right
        elif operation == "int.mul.wrap":
            value = left * right
        elif operation == "bit.and":
            value = left & right
        elif operation == "bit.or":
            value = left | right
        elif operation in ("int.shl.checked", "int.shr.checked"):
            if right >= MASKS[kind].bit_length():
                raise SourceError("Invalid checked shift count")
            value = left << right if operation == "int.shl.checked" else left >> right
        else:
            raise SourceError("Unsupported integer primitive: " + operation)
        return kind, value & MASKS[kind]

    def observe(self, row, *, fuel=500000):
        if type(fuel) is not int or fuel <= 0:
            raise SourceError("A positive source-VM fuel bound is required")
        if row["entry"] != ENTRY or row["operation"] != "to_tm":
            raise SourceError("Unknown public entry")
        if row.get("null_pointer") is True:
            if len(row["lengths"]) != 1:
                raise SourceError("Invalid raw metadata")
            owner = None
            view = View(None, 0, row["lengths"][0])
        else:
            if len(row["roots_hex"]) != 1 or len(row["views"]) != 1:
                raise SourceError("Expected one physical owner")
            spec = row["views"][0]
            if type(spec["root"]) is not int or spec["root"] != 0:
                raise SourceError("Unknown physical owner")
            owner = bytearray.fromhex(row["roots_hex"][0])
            view = View(owner, spec["offset"], spec["length"])
        context = {"fuel": fuel, "steps": 0, "calls": 0, "stores": []}
        returned = self._run(ENTRY, [
            ("mutbuf", view), ("u64", row["raw_seconds"]), ("u64", row["raw_offset"]),
        ], context, 0)
        if returned is None or returned[0] != "u64":
            raise SourceError("Public result is not the full u64 value")
        return {
            "kind": "PYTHON_SOURCE_VM_ONLY",
            "return_u64": validate("u64", returned[1]),
            "roots_after_hex": None if owner is None else [bytes(owner).hex()],
            "source_vm_steps": context["steps"],
            "source_vm_function_calls": context["calls"],
            "source_vm_stores": context["stores"],
            "C_target_calls": 0, "HIA_native_calls": 0,
            "compiler_processes": 0, "guest_executions": 0,
        }


def observe(source, row, *, fuel=500000):
    return Program(source).observe(row, fuel=fuel)
