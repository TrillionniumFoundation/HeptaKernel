"""Bounded typed HIA text interpreter for two unsigned-word gcd numeric profiles.

Only source text and Python integers are interpreted. No compiler, machine code,
library loader, ctypes, process, static-key state or integer division is used.
"""
from __future__ import annotations

import json
import re

MASK = (1 << 64) - 1
HEADER = "hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf"
EXPORTS = ("native_linux_gcd32_v1", "native_linux_gcd64_v1")
BLOCKS = ("start", "nonzero_left", "isolate", "b_loop", "b_shift", "b_ready",
          "a_loop", "a_shift", "a_ready", "equal", "order", "subtract",
          "correct", "finish", "done")
MAX_FUEL = 4096
MAX_BLOCKS = 1024
COUNTERS = {"parses": 0, "calls": 0, "returns": 0, "steps": 0,
            "blocks": 0, "checked_shifts": 0}
NAME = r"[A-Za-z_][A-Za-z0-9_]*"
BINARY = {
    "int.add.wrap", "int.sub.wrap", "int.mul.wrap", "bit.and", "bit.or",
    "int.shr.checked", "compare.eq", "compare.gt", "compare.ge",
}


def parameters(text: str) -> list[tuple[str, str]]:
    result = []
    for item in ([] if text == "" else text.split(",")):
        match = re.fullmatch("(" + NAME + r"):(u64|bool)", item)
        if match is None:
            raise ValueError(("parameter", item))
        result.append((match[1], match[2]))
    if len(result) != len({name for name, _ in result}):
        raise ValueError("duplicate parameter")
    return result


def arguments(text: str) -> list[str]:
    values = [] if not text else text.split(",")
    if any(re.fullmatch(NAME, name) is None for name in values):
        raise ValueError(("arguments", text))
    return values


def parse(raw: bytes) -> dict:
    COUNTERS["parses"] += 1
    if (type(raw) is not bytes or not 0 < len(raw) <= 8192 or
            not raw.endswith(b"end\n") or b"\r" in raw or b"\n\n" in raw):
        raise ValueError("bounded canonical source bytes")
    lines = raw.decode("ascii").splitlines()
    if len(lines) < 3 or lines[0] != HEADER:
        raise ValueError("wrong profile")
    export = re.fullmatch(r"exports\(([^()]*)\)", lines[1])
    if export is None:
        raise ValueError("missing exports")
    exports = arguments(export[1])
    if tuple(exports) != EXPORTS:
        raise ValueError("exact ordered scalar profile exports")
    funcs = {}
    current = block = None
    for number, line in enumerate(lines[2:], 3):
        if not line:
            raise ValueError("empty lines are outside the locked v1 source grammar")
        fn = re.fullmatch(r"fn (" + NAME + r")\(([^()]*)\) -> \(u64\) effects\(trap\) entry\((" + NAME + r")\)", line)
        if fn:
            if (current is not None or fn[1] in funcs or fn[1] not in EXPORTS or
                    fn[2] != "left:u64,right:u64" or fn[3] != "start"):
                raise ValueError(("exact scalar function", number))
            current = {"name": fn[1], "parameters": parameters(fn[2]),
                       "entry": fn[3], "blocks": {}, "calls": []}
            funcs[fn[1]] = current
            block = None
            continue
        if line == "end":
            if current is None or block is None:
                raise ValueError(("end", number))
            current = block = None
            continue
        if current is None:
            raise ValueError(("outside function", number, line))
        begin = re.fullmatch(r"block (" + NAME + r")\(([^()]*)\)", line)
        if begin:
            if begin[1] in current["blocks"]:
                raise ValueError("duplicate block")
            block = {"name": begin[1], "parameters": parameters(begin[2]), "ops": []}
            current["blocks"][begin[1]] = block
            continue
        if block is None or not line.startswith("  "):
            raise ValueError(("block body", number))
        text = line[2:]
        assign = re.fullmatch("(" + NAME + r"):(u64|bool) = ([a-z.]+)\(([^()]*)\)(?: (\{.*\}))?", text)
        if assign:
            attrs = {} if assign[5] is None else json.loads(assign[5])
            if type(attrs) is not dict:
                raise ValueError("nonobject attributes")
            node = {"kind": "assign", "name": assign[1], "type": assign[2],
                    "op": assign[3], "args": arguments(assign[4]), "attrs": attrs}
        else:
            jump = re.fullmatch(r"jump (" + NAME + r")\(([^()]*)\)", text)
            branch = re.fullmatch(r"branch (" + NAME + r") (" + NAME + r")\(([^()]*)\) (" + NAME + r")\(([^()]*)\)", text)
            ret = re.fullmatch(r"ret\((" + NAME + r")\)", text)
            if jump:
                node = {"kind": "jump", "target": jump[1], "args": arguments(jump[2])}
            elif branch:
                node = {"kind": "branch", "condition": branch[1],
                        "true": (branch[2], arguments(branch[3])),
                        "false": (branch[4], arguments(branch[5]))}
            elif ret:
                node = {"kind": "ret", "value": ret[1]}
            else:
                raise ValueError(("instruction", number, text))
        node["line"] = number
        block["ops"].append(node)
    if current is not None or tuple(funcs) != EXPORTS:
        raise ValueError("complete exact ordered functions")
    if any(tuple(function["blocks"]) != BLOCKS for function in funcs.values()):
        raise ValueError("fifteen exact ordered blocks")
    if any(sum(len(part["ops"]) for part in function["blocks"].values()) > 64
           for function in funcs.values()):
        raise ValueError("bounded function instruction inventory")

    def value_type(types, name):
        if name not in types:
            raise ValueError(("undefined/block-external SSA", name))
        return types[name]

    for function in funcs.values():
        blocks = function["blocks"]
        if function["entry"] not in blocks or blocks[function["entry"]]["parameters"] != function["parameters"]:
            raise ValueError("entry signature")
        definitions = set()
        for part in blocks.values():
            types = dict(part["parameters"])
            for name in types:
                if name in definitions:
                    raise ValueError(("duplicate block SSA", name))
                definitions.add(name)
            if not part["ops"] or part["ops"][-1]["kind"] not in {"ret", "jump", "branch"}:
                raise ValueError("missing terminator")
            for index, node in enumerate(part["ops"]):
                kind = node["kind"]
                if kind != "assign" and index != len(part["ops"]) - 1:
                    raise ValueError("early terminator")
                if kind == "assign":
                    name, op, args, attrs = node["name"], node["op"], node["args"], node["attrs"]
                    if name in definitions:
                        raise ValueError(("duplicate SSA", name))
                    arg_types = [value_type(types, arg) for arg in args]
                    if op == "const":
                        if (re.fullmatch(r'\{"value":[0-9]+\}', json.dumps(attrs, separators=(",", ":"))) is None or
                                not re.search(r' = const\(\) \{"value":[0-9]+\}$', lines[node["line"] - 1])):
                            raise ValueError("canonical constant annotation")
                        if args or set(attrs) != {"value"} or node["type"] != "u64" or type(attrs["value"]) is not int or not 0 <= attrs["value"] <= MASK:
                            raise ValueError("constant contract")
                    elif op in BINARY:
                        expected = "bool" if op.startswith("compare.") else "u64"
                        if attrs or arg_types != ["u64", "u64"] or node["type"] != expected:
                            raise ValueError(("binary contract", op))
                    else:
                        raise ValueError(("unsupported operation", op))
                    definitions.add(name)
                    types[name] = node["type"]
                elif kind == "ret":
                    if value_type(types, node["value"]) != "u64":
                        raise ValueError("return type")
                else:
                    targets = [(node["target"], node["args"])] if kind == "jump" else [node["true"], node["false"]]
                    if kind == "branch" and value_type(types, node["condition"]) != "bool":
                        raise ValueError("condition type")
                    for target, args in targets:
                        if target not in blocks or [value_type(types, arg) for arg in args] != [typ for _, typ in blocks[target]["parameters"]]:
                            raise ValueError("successor signature")
        if len(function["parameters"]) > 6:
            raise ValueError("scalar word limit")

    if any(function["calls"] for function in funcs.values()):
        raise ValueError("no internal or external calls in this leaf")
    return {"exports": exports, "functions": funcs}


class Interpreter:
    def __init__(self, raw: bytes):
        self.module = parse(raw)
        self.stats = {"attempted_public_calls": 0, "interpreted_public_calls": 0,
                      "function_calls": {}, "instruction_steps": 0,
                      "maximum_call_steps": 0, "checked_shifts": 0,
                      "minimum_shift": None, "maximum_shift": None}
        self.last_context = None

    @staticmethod
    def typed(value, kind):
        if kind == "u64":
            if type(value) is not int or not 0 <= value <= MASK:
                raise ValueError(("u64 value", value))
        elif kind == "bool":
            if type(value) is not bool:
                raise ValueError(("bool value", value))
        else:
            raise ValueError("type")
        return value

    def run(self, export: str, left: int, right: int, *, fuel=MAX_FUEL, trace=False) -> int:
        if type(export) is not str or export not in self.module["exports"]:
            raise ValueError("not an exact export")
        self.typed(left, "u64")
        self.typed(right, "u64")
        if type(fuel) is not int or not 1 <= fuel <= MAX_FUEL:
            raise ValueError("bounded positive fuel")
        if type(trace) is not bool:
            raise ValueError("exact trace flag")
        context = {"entry": export, "raw_arguments": (left, right), "fuel": fuel,
                   "instructions": 0, "blocks": 0, "block_visits": {},
                   "subtractions": 0, "shift_counts": {},
                   "returned": False, "result": None}
        if trace:
            context["block_states"] = []
        self.last_context = context
        budget = [0]
        COUNTERS["calls"] += 1
        self.stats["attempted_public_calls"] += 1
        try:
            result = self._call(export, [left, right], budget, context, fuel, trace)
            self.typed(result, "u64")
            context["returned"], context["result"] = True, result
            COUNTERS["returns"] += 1
            self.stats["interpreted_public_calls"] += 1
            return result
        finally:
            self.stats["maximum_call_steps"] = max(self.stats["maximum_call_steps"], budget[0])

    def _call(self, name, values, budget, context, fuel, trace):
        function = self.module["functions"][name]
        if len(values) != len(function["parameters"]):
            raise ValueError("argument count")
        self.stats["function_calls"][name] = self.stats["function_calls"].get(name, 0) + 1
        block_name = function["entry"]
        while True:
            block = function["blocks"][block_name]
            if len(values) != len(block["parameters"]):
                raise ValueError("block argument count")
            env = {key: self.typed(value, typ) for (key, typ), value in zip(block["parameters"], values)}
            if context["blocks"] >= MAX_BLOCKS:
                raise ValueError("bounded interpreter block count")
            COUNTERS["blocks"] += 1
            context["blocks"] += 1
            visits = context["block_visits"]
            visits[block_name] = visits.get(block_name, 0) + 1
            if block_name == "subtract":
                context["subtractions"] += 1
            if trace:
                context["block_states"].append((block_name, tuple(values)))
            for node in block["ops"]:
                if budget[0] >= fuel:
                    raise ValueError("bounded interpreter fuel")
                budget[0] += 1
                context["instructions"] = budget[0]
                COUNTERS["steps"] += 1
                self.stats["instruction_steps"] += 1
                kind = node["kind"]
                if kind == "assign":
                    args = [env[arg] for arg in node["args"]]
                    op = node["op"]
                    if op == "const":
                        result = node["attrs"]["value"]
                    elif op == "int.add.wrap":
                        result = (args[0] + args[1]) & MASK
                    elif op == "int.sub.wrap":
                        result = (args[0] - args[1]) & MASK
                    elif op == "int.mul.wrap":
                        result = (args[0] * args[1]) & MASK
                    elif op == "bit.and":
                        result = args[0] & args[1]
                    elif op == "bit.or":
                        result = args[0] | args[1]
                    elif op == "int.shr.checked":
                        if args[1] >= 64:
                            raise ValueError(("checked shift", args[1]))
                        result = args[0] >> args[1]
                        COUNTERS["checked_shifts"] += 1
                        self.stats["checked_shifts"] += 1
                        shifts = context["shift_counts"]
                        shifts[str(args[1])] = shifts.get(str(args[1]), 0) + 1
                        low, high = self.stats["minimum_shift"], self.stats["maximum_shift"]
                        self.stats["minimum_shift"] = args[1] if low is None else min(low, args[1])
                        self.stats["maximum_shift"] = args[1] if high is None else max(high, args[1])
                    elif op == "compare.eq":
                        result = args[0] == args[1]
                    elif op == "compare.gt":
                        result = args[0] > args[1]
                    elif op == "compare.ge":
                        result = args[0] >= args[1]
                    else:
                        raise ValueError("unimplemented parsed operation")
                    env[node["name"]] = self.typed(result, node["type"])
                elif kind == "ret":
                    return self.typed(env[node["value"]], "u64")
                else:
                    if kind == "jump":
                        target, operands = node["target"], node["args"]
                    else:
                        condition = self.typed(env[node["condition"]], "bool")
                        target, operands = node["true"] if condition else node["false"]
                    values = [env[arg] for arg in operands]
                    block_name = target
                    break
