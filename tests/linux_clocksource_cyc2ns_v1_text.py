#!/usr/bin/env python3
"""Bounded text interpreter for the clocksource_cyc2ns source, not a compiler.

No eval/exec, project author import, subprocess, ctypes, object loader or decoder.
Only explicit unsigned IR and the single admitted mutable byte view are modeled.
"""
import json
import re

MASK = (1 << 64) - 1
ENTRIES = (("native_linux_clocksource_cyc2ns_v1", "u64"),)
COUNTERS = {"parses": 0, "calls": 0, "returns": 0, "steps": 0, "stores": 0}
SCALAR_LIMITS = {"u64": MASK, "usize": MASK, "u8": 255, "bool": 1}
NAME = r"[A-Za-z_][A-Za-z_0-9]*"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def parameters(text):
    if not text:
        return ()
    result = []
    for field in text.split(","):
        match = re.fullmatch("(" + NAME + r"):(u64|usize|u8|bool|mutbuf)", field)
        require(match is not None, "typed scalar or mutable-view parameter")
        result.append(match.groups())
    require(len(result) == len({name for name, _ in result}), "duplicate parameter")
    return tuple(result)


def arguments(text):
    if not text:
        return ()
    result = tuple(text.split(","))
    require(all(re.fullmatch(NAME, x) is not None for x in result), "argument name")
    return result


def parse(source):
    COUNTERS["parses"] += 1
    require(type(source) is str and 0 < len(source) <= 16384, "bounded text")
    lines = source.splitlines()
    require(len(lines) >= 2, "header")
    require(lines[0] == "hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf", "profile")
    require(lines[1] == "exports(" + ",".join(n for n, _ in ENTRIES) + ")", "exports")
    functions = {}
    function = None
    block = None
    for line in lines[2:]:
        match = re.fullmatch(
            r"fn (" + NAME + r")\(([^)]*)\) -> \((u64|bool)\) effects\(write,trap\) entry\(start\)", line)
        if match:
            require(function is None, "nested function")
            name, params, result = match.groups()
            require(name not in functions, "duplicate function")
            require((name, result) in ENTRIES, "exact scalar result contract")
            require(parameters(params) == (("cycles", "u64"), ("raw_mult", "u64"),
                                           ("raw_shift", "u64"), ("output", "mutbuf")),
                    "three raw u64 words and one mutable view")
            function = {"name": name, "parameters": parameters(params),
                        "result": result, "blocks": {}}
            functions[name] = function
            block = None
            continue
        if line == "end":
            require(function is not None and block is not None, "unmatched end")
            function = block = None
            continue
        require(function is not None, "outside function")
        match = re.fullmatch(r"block (" + NAME + r")\(([^)]*)\)", line)
        if match:
            name, params = match.groups()
            require(name not in function["blocks"], "duplicate block")
            block = {"parameters": parameters(params), "lines": []}
            function["blocks"][name] = block
            continue
        require(block is not None and line.startswith("  "), "instruction indentation")
        block["lines"].append(line[2:])
    require(function is None and tuple(functions) == tuple(n for n, _ in ENTRIES),
            "complete exact function set")
    for function in functions.values():
        blocks = function["blocks"]
        require(1 <= len(blocks) <= 8 and "start" in blocks, "block bound")
        require(blocks["start"]["parameters"] == function["parameters"], "entry binding")
        for label, block in blocks.items():
            scope = dict(block["parameters"])
            require(1 <= len(block["lines"]) <= 64, "instruction bound")
            instructions = []
            for index, line in enumerate(block["lines"]):
                last = index == len(block["lines"]) - 1
                match = re.fullmatch(
                    "(" + NAME + r"):(u64|usize|u8|bool) = ([a-z.]+)\(([^)]*)\)(?: (\{.*\}))?", line)
                if match:
                    require(not last, "missing terminator")
                    name, value_type, operation, args, annotation = match.groups()
                    args = arguments(args)
                    require(name not in scope, "duplicate SSA value")
                    require(all(x in scope for x in args), "unknown SSA argument")
                    if operation == "const":
                        require(not args and value_type in ("u64", "usize"), "word constant")
                        value = json.loads(annotation or "null")
                        require(type(value) is dict and set(value) == {"value"}, "const annotation")
                        value = value["value"]
                        require(type(value) is int and 0 <= value <= SCALAR_LIMITS[value_type], "constant range")
                    elif operation in ("int.sub.wrap", "int.mul.wrap", "int.shr.checked", "bit.and"):
                        require(annotation is None and value_type == "u64" and len(args) == 2,
                                "unsigned arithmetic contract")
                        require(all(scope[x] == "u64" for x in args), "u64 arithmetic operands")
                        value = None
                    elif operation in ("compare.eq", "compare.lt", "compare.gt"):
                        require(annotation is None and value_type == "bool" and len(args) == 2,
                                "comparison contract")
                        require(scope[args[0]] == scope[args[1]] and scope[args[0]] in ("u64", "usize"),
                                "same unsigned compare operands")
                        value = None
                    elif operation == "buffer.len":
                        require(annotation is None and value_type == "usize" and len(args) == 1
                                and scope[args[0]] == "mutbuf", "mutable view length")
                        value = None
                    elif operation == "int.cast":
                        require(value_type == "u8" and len(args) == 1 and scope[args[0]] == "u64",
                                "byte truncation")
                        require(json.loads(annotation or "null") == {"mode": "wrap"},
                                "explicit wrapping cast")
                        value = None
                    else:
                        raise ValueError("operation outside scalar interpreter whitelist")
                    scope[name] = value_type
                    instructions.append(("assign", name, value_type, operation, args, value))
                    continue
                match = re.fullmatch(r"_ = buffer\.store\(([^)]*)\)", line)
                if match:
                    require(not last, "store cannot terminate")
                    args = arguments(match.group(1))
                    require(len(args) == 3 and all(x in scope for x in args), "store arguments")
                    require(tuple(scope[x] for x in args) == ("mutbuf", "usize", "u8"),
                            "mutable byte store contract")
                    instructions.append(("store", args))
                    continue
                match = re.fullmatch(
                    "branch (" + NAME + ") (" + NAME + r")\(([^)]*)\) ("
                    + NAME + r")\(([^)]*)\)", line)
                if match:
                    require(last, "branch must terminate")
                    condition, true_label, true_args, false_label, false_args = match.groups()
                    require(scope.get(condition) == "bool", "boolean branch")
                    targets = []
                    for target, raw_args in ((true_label, true_args), (false_label, false_args)):
                        args = arguments(raw_args)
                        require(target in blocks, "unknown target")
                        require(all(x in scope for x in args), "unknown branch value")
                        require(tuple(scope[x] for x in args)
                                == tuple(t for _, t in blocks[target]["parameters"]),
                                "exact branch parameter binding")
                        targets.append((target, args))
                    instructions.append(("branch", condition, tuple(targets)))
                    continue
                match = re.fullmatch(r"ret\((" + NAME + r")\)", line)
                if match:
                    require(last and scope.get(match.group(1)) == function["result"],
                            "exact return type")
                    instructions.append(("return", match.group(1)))
                    continue
                raise ValueError("unrecognized instruction or forbidden effect")
            require(instructions[-1][0] in ("branch", "return"), "terminal required")
            block["instructions"] = tuple(instructions)

        visited, active = set(), set()

        def visit(label):
            require(label not in active, "cycle not admitted")
            if label in visited:
                return
            active.add(label)
            terminal = blocks[label]["instructions"][-1]
            if terminal[0] == "branch":
                for target, _ in terminal[2]:
                    visit(target)
            active.remove(label)
            visited.add(label)

        visit("start")
        require(visited == set(blocks), "unreachable block")
    return functions


def run(functions, entry, cycles, raw_mult, raw_shift, output):
    words = (cycles, raw_mult, raw_shift)
    require(all(type(word) is int and 0 <= word <= MASK for word in words),
            "three raw input u64 words")
    require(type(output) in (bytearray, memoryview), "mutable output bytes")
    view = memoryview(output)
    require(view.ndim == 1 and view.format == "B" and view.c_contiguous and not view.readonly,
            "resident writable byte view")
    require(entry in functions, "known entry")
    COUNTERS["calls"] += 1
    function = functions[entry]
    label, supplied = "start", (*words, view)
    trace = []
    writes = []
    steps = 0
    for _ in range(8):
        block = function["blocks"][label]
        require(len(supplied) == len(block["parameters"]), "block argument count")
        scope = {name: value for (name, _), value in zip(block["parameters"], supplied)}
        trace.append(label)
        for instruction in block["instructions"]:
            steps += 1
            COUNTERS["steps"] += 1
            require(steps <= 256, "instruction fuel")
            if instruction[0] == "assign":
                _, name, value_type, operation, args, literal = instruction
                values = tuple(scope[x] for x in args)
                if operation == "const":
                    value = literal
                elif operation == "int.sub.wrap":
                    value = (values[0] - values[1]) & MASK
                elif operation == "int.mul.wrap":
                    value = (values[0] * values[1]) & MASK
                elif operation == "int.shr.checked":
                    require(values[1] < 64, "checked unsigned shift")
                    value = values[0] >> values[1]
                elif operation == "bit.and":
                    value = values[0] & values[1]
                elif operation == "buffer.len":
                    value = len(values[0])
                elif operation == "int.cast":
                    value = values[0] & 255
                elif operation == "compare.eq":
                    value = int(values[0] == values[1])
                elif operation == "compare.lt":
                    value = int(values[0] < values[1])
                elif operation == "compare.gt":
                    value = int(values[0] > values[1])
                else:
                    raise ValueError("unvalidated operation")
                require(type(value) is int and 0 <= value <= SCALAR_LIMITS[value_type],
                        "typed scalar result")
                if value_type == "bool":
                    require(value in (0, 1), "canonical boolean")
                scope[name] = value
            elif instruction[0] == "store":
                target, offset, octet = (scope[x] for x in instruction[1])
                require(type(offset) is int and 0 <= offset < len(target), "checked byte store")
                require(type(octet) is int and 0 <= octet <= 255, "byte value")
                target[offset] = octet
                writes.append((offset, octet))
                COUNTERS["stores"] += 1
            elif instruction[0] == "branch":
                condition = scope[instruction[1]]
                require(condition in (0, 1), "canonical branch")
                label, names = instruction[2][0 if condition == 1 else 1]
                supplied = tuple(scope[x] for x in names)
                break
            else:
                result = scope[instruction[1]]
                require(type(result) is int and 0 <= result <= MASK, "full raw return")
                if function["result"] == "bool":
                    require(result in (0, 1), "bool full-word result")
                COUNTERS["returns"] += 1
                return {"return": result, "blocks": tuple(trace), "instructions": steps,
                        "writes": tuple(writes)}
    raise ValueError("block fuel")


def interpret(source, entry, *words):
    return run(parse(source), entry, *words)["return"]
