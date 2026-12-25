#!/usr/bin/env python3
"""Typed interpreter of bounded live-overlap bitmap-fold HIA; no native code or oracle."""
import json
import re

MASK = (1 << 64) - 1
EXPORTS = ("native_linux_bitmap_fold32_v1", "native_linux_bitmap_fold64_v1")
NAME = r"[A-Za-z_][A-Za-z_0-9]*"
LIMITS = {"u64": MASK, "usize": MASK, "u8": 255, "bool": 1}
SIGNATURES = {
    EXPORTS[0]: (("mutbuf", "u64", "u64", "u64", "u64"), ("read", "write", "trap")),
    EXPORTS[1]: (("mutbuf", "u64", "u64", "u64", "u64"), ("read", "write", "trap")),
    "fold_validate": (("mutbuf", "u64", "u64", "u64", "u64"), ("read", "trap")),
    "fold_load8_last": (("mutbuf", "usize"), ("read", "trap")),
    "fold_store4": (("mutbuf", "usize", "u64"), ("write", "trap")),
    "fold_store8": (("mutbuf", "usize", "u64"), ("write", "trap")),
    "fold_zero_bytes": (("mutbuf", "usize", "usize"), ("write", "trap")),
    "fold_reduce": (("u64", "u64"), ("trap",)),
    "fold_seed_bounds": (("u64", "u64", "u64"), ("trap",)),
    "fold_span": (("mutbuf", "u64", "u64"), ("read", "trap")),
    "fold_span_tail": (("mutbuf", "usize", "u64", "u64"), ("read", "trap")),
    "fold_copy_bits": (("mutbuf", "usize", "usize", "u64"), ("read", "write", "trap")),
    "fold_or_bits": (("mutbuf", "usize", "u64", "u64"), ("read", "write", "trap")),
    "fold_forward": (("mutbuf", "usize", "u64", "u64"), ("read", "write", "trap")),
    "fold_short_forward": (("mutbuf", "usize", "u64", "u64"), ("read", "write", "trap")),
    "fold_feedback": (("mutbuf", "u64", "u64", "u64", "u64"), ("read", "write", "trap")),
    "fold_small": (("mutbuf", "u64", "u64", "u64", "u64"), ("read", "write", "trap")),
    "fold_any_seed": (("mutbuf", "u64", "u64"), ("read", "trap")),
    "fold_engine": (("mutbuf", "u64", "u64", "u64", "u64"), ("read", "write", "trap")),
}
INSTRUCTION_FUEL = {name: 65536 for name in EXPORTS}
BLOCK_FUEL = {name: 8192 for name in EXPORTS}
COUNTERS = {"parses": 0, "calls": 0, "returns": 0, "instructions": 0,
            "blocks": 0, "internal_calls": 0, "loads": 0, "stores": 0}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def annotation(text):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result, "duplicate annotation key")
            result[key] = value
        return result
    return json.loads(text or "null", object_pairs_hook=unique)


def parameters(text):
    result = []
    for field in text.split(",") if text else ():
        match = re.fullmatch("(" + NAME + r"):(u64|usize|u8|bool|readbuf|mutbuf)", field)
        require(match is not None, "typed scalar/view parameter")
        result.append(match.groups())
    require(len(result) == len({name for name, _ in result}), "unique parameters")
    return tuple(result)


def arguments(text):
    result = tuple(text.split(",")) if text else ()
    require(all(re.fullmatch(NAME, value) for value in result), "argument names")
    return result


def parse(source):
    COUNTERS["parses"] += 1
    require(type(source) is str and 0 < len(source) <= 65536 and source.endswith("\n"), "complete bounded source")
    lines = source.splitlines()
    require(len(lines) <= 1024 and tuple(lines[:2]) == (
        "hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf",
        "exports(" + ",".join(EXPORTS) + ")"), "exact public profile")
    functions = {}
    function = block = None
    for line in lines[2:]:
        match = re.fullmatch(r"fn (" + NAME + r")\(([^)]*)\) -> \(u64\) effects\(([^)]*)\) entry\(start\)", line)
        if match:
            require(function is None, "no nested function")
            name, raw_parameters, raw_effects = match.groups()
            require(name in SIGNATURES and name not in functions, "exact unique functions")
            params = parameters(raw_parameters)
            effects = tuple(raw_effects.split(",")) if raw_effects else ()
            require((tuple(t for _, t in params), effects) == SIGNATURES[name], "signature/effects")
            function = {"name": name, "parameters": params, "effects": effects, "blocks": {}}
            functions[name] = function
            block = None
            continue
        if line == "end":
            require(function is not None and block is not None, "complete function")
            function = block = None
            continue
        require(function is not None, "outside function or blank line")
        match = re.fullmatch(r"block (" + NAME + r")\(([^)]*)\)", line)
        if match:
            name, raw_parameters = match.groups()
            require(name not in function["blocks"], "unique block")
            block = {"parameters": parameters(raw_parameters), "lines": []}
            function["blocks"][name] = block
            continue
        require(block is not None and line.startswith("  "), "instruction indentation")
        block["lines"].append(line[2:])
    require(function is None and tuple(functions) == tuple(SIGNATURES), "complete exact public/private functions")
    calls = {name: set() for name in functions}
    for function in functions.values():
        definitions = set()
        blocks = function["blocks"]
        require(1 <= len(blocks) <= 40 and "start" in blocks, "bounded bitmap-fold blocks")
        require(blocks["start"]["parameters"] == function["parameters"], "entry binding")
        require(sum(2 if typ in ("readbuf", "mutbuf") else 1 for _, typ in function["parameters"]) <= 6, "bounded public/helper argument words")
        if function["name"] in EXPORTS:
            require(sum(2 if typ in ("readbuf", "mutbuf") else 1 for _, typ in function["parameters"]) == 6, "six flattened public words")
        for block in blocks.values():
            require(len(block["parameters"]) <= 16 and
                    sum(2 if typ in ("readbuf", "mutbuf") else 1
                        for _, typ in block["parameters"]) <= 16,
                    "qualified compiler typed and physical block parameter caps")
            scope = dict(block["parameters"])
            require(definitions.isdisjoint(scope), "function-wide SSA block parameters")
            definitions.update(scope)
            require(1 <= len(block["lines"]) <= 16, "bounded instructions")
            code = []
            def edge(target, raw_args):
                args = arguments(raw_args)
                require(target in blocks and target != "start", "known non-entry edge")
                require(all(x in scope for x in args), "edge SSA values")
                require(tuple(scope[x] for x in args) == tuple(t for _, t in blocks[target]["parameters"]), "all edge types")
                return target, args
            for index, line in enumerate(block["lines"]):
                last = index == len(block["lines"]) - 1
                match = re.fullmatch("(" + NAME + r"):(u64|usize|u8|bool) = ([a-z.]+)\(([^)]*)\)(?: (\{.*\}))?", line)
                if match:
                    require(not last, "assignment requires terminal")
                    name, typ, op, raw_args, raw_annotation = match.groups()
                    args = arguments(raw_args)
                    require(name not in scope and all(x in scope for x in args), "block-local SSA")
                    types = tuple(scope[x] for x in args)
                    literal = None
                    if op == "const":
                        literal_object = annotation(raw_annotation)
                        require(not args and type(literal_object) is dict and set(literal_object) == {"value"}, "constant annotation")
                        literal = literal_object["value"]
                        require(type(literal) is int and 0 <= literal <= LIMITS[typ], "typed constant range")
                    elif op in ("int.add.wrap", "int.sub.wrap", "int.mul.wrap"):
                        require(raw_annotation is None and typ in ("u64", "usize") and types == (typ, typ), "wrapping arithmetic types")
                    elif op in ("int.shl.checked", "int.shr.checked", "int.rem.checked"):
                        require(raw_annotation is None and typ == "u64" and types == ("u64", "u64"), "checked integer types")
                        require("trap" in function["effects"], "checked integer effect")
                    elif op in ("bit.and", "bit.or"):
                        require(raw_annotation is None and typ in ("u64", "u8") and types == (typ, typ), "same-width bit operation types")
                    elif op == "bit.not":
                        require(raw_annotation is None and typ == "u64" and types == ("u64",), "unary bit complement type")
                    elif op in ("compare.eq", "compare.ne", "compare.lt", "compare.le", "compare.gt", "compare.ge"):
                        require(raw_annotation is None and typ == "bool" and len(types) == 2 and
                                types[0] == types[1] and types[0] in ("u64", "usize"), "unsigned comparison types")
                    elif op == "buffer.len":
                        require(raw_annotation is None and typ == "usize" and types in (("readbuf",), ("mutbuf",)), "view length types")
                    elif op == "buffer.load":
                        require(raw_annotation is None and typ == "u8" and types == ("mutbuf", "usize"), "mutable byte load types")
                        require({"read", "trap"} <= set(function["effects"]), "byte load effects")
                    elif op == "int.cast":
                        require(typ in ("u64", "usize", "u8") and len(types) == 1 and types[0] in ("u64", "usize", "u8") and annotation(raw_annotation) == {"mode": "wrap"}, "unsigned wrapping cast")
                    elif op == "call":
                        call = annotation(raw_annotation)
                        require(type(call) is dict and set(call) == {"function"}, "exact named call annotation")
                        literal = call["function"]
                        require(type(literal) is str and literal in SIGNATURES and typ == "u64" and types == SIGNATURES[literal][0], "complete local call signature")
                        require(set(SIGNATURES[literal][1]) <= set(function["effects"]), "call effect inclusion")
                        calls[function["name"]].add(literal)
                    else:
                        raise ValueError("operation outside leaf grammar")
                    require(name not in definitions, "function-wide SSA instruction result")
                    definitions.add(name)
                    scope[name] = typ
                    code.append(("assign", name, typ, op, args, literal))
                    continue
                match = re.fullmatch(r"_ = buffer.store\(([^)]*)\)", line)
                if match:
                    require(not last and {"write", "trap"} <= set(function["effects"]), "store effects and terminal")
                    args = arguments(match.group(1))
                    require(all(x in scope for x in args) and tuple(scope[x] for x in args) == ("mutbuf", "usize", "u8"), "store types")
                    code.append(("store", args))
                    continue
                match = re.fullmatch("branch (" + NAME + ") (" + NAME + r")\(([^)]*)\) (" + NAME + r")\(([^)]*)\)", line)
                if match:
                    condition, yes, yes_args, no, no_args = match.groups()
                    require(last and scope.get(condition) == "bool", "terminal canonical branch")
                    code.append(("branch", condition, (edge(yes, yes_args), edge(no, no_args))))
                    continue
                match = re.fullmatch("jump (" + NAME + r")\(([^)]*)\)", line)
                if match:
                    require(last, "terminal jump")
                    code.append(("jump", edge(*match.groups())))
                    continue
                match = re.fullmatch(r"ret\((" + NAME + r")\)", line)
                if match:
                    require(last and scope.get(match.group(1)) == "u64", "full-word return")
                    code.append(("return", match.group(1)))
                    continue
                raise ValueError("unrecognized instruction or effect")
            require(code[-1][0] in ("branch", "jump", "return"), "terminal required")
            block["instructions"] = tuple(code)
        pending, reached = ["start"], set()
        while pending:
            label = pending.pop()
            if label in reached:
                continue
            reached.add(label)
            terminal = blocks[label]["instructions"][-1]
            if terminal[0] == "branch":
                pending.extend(target for target, _ in terminal[2])
            elif terminal[0] == "jump":
                pending.append(terminal[1][0])
        require(reached == set(blocks), "all blocks reachable")
    require(calls == {
        EXPORTS[0]: {"fold_validate", "fold_engine"},
        EXPORTS[1]: {"fold_validate", "fold_engine"},
        "fold_validate": set(),
        "fold_load8_last": set(),
        "fold_store4": set(),
        "fold_store8": set(),
        "fold_zero_bytes": set(),
        "fold_reduce": set(),
        "fold_seed_bounds": set(),
        "fold_span": {"fold_load8_last", "fold_span_tail"},
        "fold_span_tail": set(),
        "fold_copy_bits": set(),
        "fold_or_bits": set(),
        "fold_forward": set(),
        "fold_short_forward": set(),
        "fold_feedback": {"fold_short_forward", "fold_forward", "fold_or_bits"},
        "fold_small": {"fold_seed_bounds", "fold_load8_last", "fold_reduce", "fold_span_tail", "fold_zero_bytes", "fold_store4", "fold_store8"},
        "fold_any_seed": set(),
        "fold_engine": {"fold_seed_bounds", "fold_any_seed", "fold_zero_bytes", "fold_copy_bits", "fold_small", "fold_feedback", "fold_or_bits", "fold_span", "fold_store8"},
    }, "exact acyclic four-frame helper graph")
    return functions


def checked_value(value, typ):
    if typ in ("readbuf", "mutbuf"):
        require(type(value) is memoryview and value.ndim == 1 and value.format == "B" and
                value.c_contiguous, "resident contiguous byte view")
        require(value.readonly if typ == "readbuf" else not value.readonly,
                "declared readonly or mutable view")
    else:
        require(type(value) is int and 0 <= value <= LIMITS[typ], "typed scalar value")
    return value


def run(program, entry, *args, fuel=None, trace=False):
    require(type(entry) is str and entry in EXPORTS, "declared public interpreter entry")
    require(len(args) == len(SIGNATURES[entry][0]), "complete argument count")
    supplied_args = []
    for value, typ in zip(args, SIGNATURES[entry][0]):
        if typ == "readbuf":
            require(type(value) in (bytes, bytearray, memoryview), "complete byte input")
            value = memoryview(value).toreadonly()
        elif typ == "mutbuf":
            require(type(value) in (bytearray, memoryview), "mutable byte root")
            value = memoryview(value)
        supplied_args.append(checked_value(value, typ))
    require(len(supplied_args) == 5 and type(supplied_args[0]) is memoryview and
            not supplied_args[0].readonly, "one complete mutable arena and four raw scalar words")
    limit = INSTRUCTION_FUEL[entry] if fuel is None else fuel
    require(type(limit) is int and 0 < limit <= INSTRUCTION_FUEL[entry],
            "bounded requested instruction fuel")
    require(type(trace) is bool, "explicit trace flag")
    COUNTERS["calls"] += 1
    context = {"instructions": 0, "blocks": 0, "loads": [], "stores": [], "memory_events": [],
               "block_visits": {}, "active_frames_max": 0}

    def execute(name, values, depth):
        require(type(depth) is int and 0 <= depth <= 3 and name in program, "four frames with shared transitive fuel")
        function = program[name]
        require(len(values) == len(function["parameters"]), "function arity")
        context["active_frames_max"] = max(context["active_frames_max"], depth + 1)
        label, supplied = "start", tuple(values)
        for _ in range(BLOCK_FUEL[entry] + 1):
            block = function["blocks"][label]
            require(len(supplied) == len(block["parameters"]), "block arity")
            scope = {n: checked_value(v, t) for (n, t), v in zip(block["parameters"], supplied)}
            if trace:
                context.setdefault("block_states", []).append({
                    "block": name + ":" + label,
                    "scalars": {n: v for (n, typ), v in zip(block["parameters"], supplied)
                                if typ not in ("readbuf", "mutbuf")}})
            context["blocks"] += 1
            COUNTERS["blocks"] += 1
            require(context["blocks"] <= BLOCK_FUEL[entry], "transitive block fuel")
            key = name + ":" + label
            context["block_visits"][key] = context["block_visits"].get(key, 0) + 1
            for instruction in block["instructions"]:
                context["instructions"] += 1
                COUNTERS["instructions"] += 1
                require(context["instructions"] <= limit, "transitive instruction fuel")
                kind = instruction[0]
                if kind == "assign":
                    _, target, typ, op, names, literal = instruction
                    operands = tuple(scope[n] for n in names)
                    if op == "const":
                        value = literal
                    elif op == "int.add.wrap":
                        value = (operands[0] + operands[1]) & MASK
                    elif op == "int.sub.wrap":
                        value = (operands[0] - operands[1]) & MASK
                    elif op == "int.mul.wrap":
                        value = (operands[0] * operands[1]) & MASK
                    elif op == "int.rem.checked":
                        require(operands[1] != 0, "checked remainder divisor")
                        value = operands[0] % operands[1]
                    elif op in ("int.shl.checked", "int.shr.checked"):
                        require(0 <= operands[1] < 64, "checked shift range")
                        value = ((operands[0] << operands[1]) & MASK) if op == "int.shl.checked" else operands[0] >> operands[1]
                    elif op == "bit.and":
                        value = operands[0] & operands[1]
                    elif op == "bit.or":
                        value = operands[0] | operands[1]
                    elif op == "bit.not":
                        value = (~operands[0]) & MASK
                    elif op == "compare.eq":
                        value = int(operands[0] == operands[1])
                    elif op == "compare.ne":
                        value = int(operands[0] != operands[1])
                    elif op == "compare.lt":
                        value = int(operands[0] < operands[1])
                    elif op == "compare.le":
                        value = int(operands[0] <= operands[1])
                    elif op == "compare.gt":
                        value = int(operands[0] > operands[1])
                    elif op == "compare.ge":
                        value = int(operands[0] >= operands[1])
                    elif op == "buffer.len":
                        value = len(operands[0])
                    elif op == "buffer.load":
                        view, offset = operands
                        require(type(offset) is int and 0 <= offset < len(view), "checked byte load")
                        value = view[offset]
                        require(view is supplied_args[0], "load belongs to the complete supplied arena")
                        context["loads"].append((name, offset, value))
                        context["memory_events"].append(("load", offset, value))
                        COUNTERS["loads"] += 1
                    elif op == "int.cast":
                        value = operands[0] & LIMITS[typ]
                    elif op == "call":
                        COUNTERS["internal_calls"] += 1
                        value = execute(literal, operands, depth + 1)
                    else:
                        raise ValueError("unvalidated operation")
                    scope[target] = checked_value(value, typ)
                elif kind == "store":
                    view, offset, value = (scope[n] for n in instruction[1])
                    require(type(offset) is int and 0 <= offset < len(view), "checked byte store")
                    require(view is supplied_args[0], "store belongs to the complete supplied arena")
                    view[offset] = value
                    context["stores"].append((offset, value))
                    context["memory_events"].append(("store", offset, value))
                    COUNTERS["stores"] += 1
                elif kind == "branch":
                    condition = scope[instruction[1]]
                    require(type(condition) is int and condition in (0, 1), "canonical branch")
                    label, names = instruction[2][0 if condition else 1]
                    supplied = tuple(scope[n] for n in names)
                    break
                elif kind == "jump":
                    label, names = instruction[1]
                    supplied = tuple(scope[n] for n in names)
                    break
                else:
                    require(kind == "return", "known terminal")
                    return checked_value(scope[instruction[1]], "u64")
            else:
                raise ValueError("unterminated block")
        raise ValueError("local block fuel")
    result = execute(entry, tuple(supplied_args), 0)
    COUNTERS["returns"] += 1
    return {"return": result, **context}
