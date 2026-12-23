#!/usr/bin/env python3
"""Bounded typed composition interpreter using the two original leaf interpreters."""
import json
import re
import linux_clocksource_delta_v1_text as delta_vm
import linux_clocksource_cyc2ns_v1_text as cyc_vm

MASK = (1 << 64) - 1
ENTRY = "native_linux_clocksource_elapsed_v1"
DELTA = "native_linux_clocksource_delta_v1"
CYC = "native_linux_clocksource_cyc2ns_v1"
HELPER = "elapsed_read_u64_le"
NAME = r"[A-Za-z_][A-Za-z_0-9]*"
LIMITS = {"u64": MASK, "usize": MASK, "u8": 255, "bool": 1}
SIGNATURES = {
    ENTRY: (("readbuf", "mutbuf"), ("read", "write", "trap")),
    HELPER: (("readbuf", "usize"), ("read", "trap")),
    DELTA: (("u64", "u64", "u64", "u64"), ()),
    CYC: (("u64", "u64", "u64", "mutbuf"), ("write", "trap")),
}
DECLARATIONS = (
    "import " + DELTA + "(u64,u64,u64,u64) -> (u64) effects()",
    "import " + CYC + "(u64,u64,u64,mutbuf) -> (u64) effects(write,trap)",
)
COUNTERS = {"parses": 0, "calls": 0, "returns": 0, "instructions": 0,
            "reads": 0, "internal_calls": 0, "provider_calls": 0}

def require(condition, message):
    if not condition:
        raise ValueError(message)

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
    require(all(re.fullmatch(NAME, x) for x in result), "argument names")
    return result

def parse(source):
    COUNTERS["parses"] += 1
    require(type(source) is str and 0 < len(source) <= 16384, "bounded source")
    lines = source.splitlines()
    require(tuple(lines[:4]) == (
        "hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf",
        "exports(" + ENTRY + ")", *DECLARATIONS), "complete import/export profile")
    functions = {}
    function = block = None
    for line in lines[4:]:
        match = re.fullmatch(r"fn (" + NAME + r")\(([^)]*)\) -> \(u64\) effects\(([^)]*)\) entry\(start\)", line)
        if match:
            require(function is None, "no nested function")
            name, raw_parameters, raw_effects = match.groups()
            require(name in (ENTRY, HELPER) and name not in functions, "exact local functions")
            params = parameters(raw_parameters)
            effects = tuple(raw_effects.split(",")) if raw_effects else ()
            require((tuple(t for _, t in params), effects) == SIGNATURES[name], "local signature/effects")
            function = {"name": name, "parameters": params, "effects": effects, "blocks": {}}
            functions[name] = function
            block = None
            continue
        if line == "end":
            require(function is not None and block is not None, "complete function")
            function = block = None
            continue
        require(function is not None, "outside function")
        match = re.fullmatch(r"block (" + NAME + r")\(([^)]*)\)", line)
        if match:
            name, raw_parameters = match.groups()
            require(name not in function["blocks"], "unique block")
            block = {"parameters": parameters(raw_parameters), "lines": []}
            function["blocks"][name] = block
            continue
        require(block is not None and line.startswith("  "), "instruction indentation")
        block["lines"].append(line[2:])
    require(function is None and tuple(functions) == (ENTRY, HELPER), "complete exact local functions")
    call_graph = {name: set() for name in functions}
    for function in functions.values():
        blocks = function["blocks"]
        require(1 <= len(blocks) <= 8 and "start" in blocks, "bounded blocks")
        require(blocks["start"]["parameters"] == function["parameters"], "entry binding")
        for block in blocks.values():
            scope = dict(block["parameters"])
            require(1 <= len(block["lines"]) <= 64, "bounded instructions")
            code = []
            for index, line in enumerate(block["lines"]):
                last = index == len(block["lines"]) - 1
                match = re.fullmatch("(" + NAME + r"):(u64|usize|u8|bool) = ([a-z.]+)\(([^)]*)\)(?: (\{.*\}))?", line)
                if match:
                    require(not last, "instruction needs a terminator")
                    name, typ, op, raw_args, annotation = match.groups()
                    args = arguments(raw_args)
                    require(name not in scope and all(x in scope for x in args), "SSA binding")
                    types = tuple(scope[x] for x in args)
                    value = None
                    if op == "const":
                        require(not args and typ in ("u64", "usize"), "word constant")
                        literal = json.loads(annotation or "null")
                        require(type(literal) is dict and set(literal) == {"value"}, "literal annotation")
                        value = literal["value"]
                        require(type(value) is int and 0 <= value <= LIMITS[typ], "constant bounds")
                    elif op == "int.add.wrap":
                        require(annotation is None and typ in ("u64", "usize") and types == (typ, typ), "wrapping word add")
                    elif op in ("int.shl.checked", "bit.or"):
                        require(annotation is None and typ == "u64" and types == ("u64", "u64"), "unsigned bit operation")
                    elif op == "compare.eq":
                        require(annotation is None and typ == "bool" and len(types) == 2 and types[0] == types[1] and types[0] in ("u64", "usize"), "unsigned equality")
                    elif op == "buffer.len":
                        require(annotation is None and typ == "usize" and len(types) == 1 and types[0] in ("readbuf", "mutbuf"), "view length")
                    elif op == "buffer.load":
                        require(annotation is None and typ == "u8" and types == ("readbuf", "usize"), "read-only byte access")
                        require("read" in function["effects"] and "trap" in function["effects"], "load effects")
                    elif op == "int.cast":
                        require(typ == "u64" and types == ("u8",) and json.loads(annotation or "null") == {"mode": "wrap"}, "byte widening")
                    elif op == "call":
                        literal = json.loads(annotation or "null")
                        require(type(literal) is dict and set(literal) == {"function"}, "named call annotation")
                        value = literal["function"]
                        require(value in SIGNATURES and typ == "u64", "known scalar call")
                        require(types == SIGNATURES[value][0], "complete call signature")
                        require(set(SIGNATURES[value][1]) <= set(function["effects"]), "call effect inclusion")
                        if value in functions:
                            call_graph[function["name"]].add(value)
                    else:
                        raise ValueError("operation outside composition grammar")
                    scope[name] = typ
                    code.append(("assign", name, typ, op, args, value))
                    continue
                match = re.fullmatch("branch (" + NAME + ") (" + NAME + r")\(([^)]*)\) (" + NAME + r")\(([^)]*)\)", line)
                if match:
                    require(last, "terminal branch")
                    condition, yes, yes_args, no, no_args = match.groups()
                    require(scope.get(condition) == "bool", "canonical branch input")
                    targets = []
                    for target, raw_args in ((yes, yes_args), (no, no_args)):
                        args = arguments(raw_args)
                        require(target in blocks and all(x in scope for x in args), "branch target/arguments")
                        require(tuple(scope[x] for x in args) == tuple(t for _, t in blocks[target]["parameters"]), "branch types")
                        targets.append((target, args))
                    code.append(("branch", condition, tuple(targets)))
                    continue
                match = re.fullmatch(r"ret\((" + NAME + r")\)", line)
                if match:
                    require(last and scope.get(match.group(1)) == "u64", "full-word return")
                    code.append(("return", match.group(1)))
                    continue
                raise ValueError("unrecognized instruction or effect")
            require(code[-1][0] in ("branch", "return"), "terminal required")
            block["instructions"] = tuple(code)
        visited, active = set(), set()
        def visit(label):
            require(label not in active, "acyclic blocks")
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
        require(visited == set(blocks), "all blocks reachable")
    visited, active = set(), set()
    def call_visit(name):
        require(name not in active, "acyclic local calls")
        if name in visited:
            return
        active.add(name)
        for target in call_graph[name]:
            call_visit(target)
        active.remove(name)
        visited.add(name)
    call_visit(ENTRY)
    require(visited == set(functions), "all local functions reachable")
    return functions

def run(program, delta_program, cyc_program, sample, output):
    require(type(sample) in (bytes, bytearray, memoryview), "read-only byte input")
    require(type(output) in (bytearray, memoryview), "mutable output")
    sample_view, output_view = memoryview(sample), memoryview(output)
    for view in (sample_view, output_view):
        require(view.ndim == 1 and view.format == "B" and view.c_contiguous, "contiguous byte view")
    require(not output_view.readonly, "writable output")
    sample_view = sample_view.toreadonly()
    COUNTERS["calls"] += 1
    context = {"instructions": 0, "reads": [], "internal_calls": [], "provider_calls": [], "blocks": []}
    def execute(name, values, depth=0):
        require(depth <= 2 and name in program, "bounded local call")
        function = program[name]
        require(len(values) == len(function["parameters"]), "function arity")
        label, supplied = "start", tuple(values)
        for _ in range(8):
            block = function["blocks"][label]
            require(len(supplied) == len(block["parameters"]), "block arity")
            scope = {n: v for (n, _), v in zip(block["parameters"], supplied)}
            context["blocks"].append((name, label))
            for instruction in block["instructions"]:
                context["instructions"] += 1
                COUNTERS["instructions"] += 1
                require(context["instructions"] <= 1024, "composition instruction fuel")
                if instruction[0] == "assign":
                    _, target, typ, op, args, literal = instruction
                    values = tuple(scope[x] for x in args)
                    if op == "const":
                        value = literal
                    elif op == "int.add.wrap":
                        value = (values[0] + values[1]) & MASK
                    elif op == "int.shl.checked":
                        require(0 <= values[1] < 64, "checked shift range")
                        value = (values[0] << values[1]) & MASK
                    elif op == "bit.or":
                        value = values[0] | values[1]
                    elif op == "compare.eq":
                        value = int(values[0] == values[1])
                    elif op == "buffer.len":
                        value = len(values[0])
                    elif op == "buffer.load":
                        buffer, index = values
                        require(type(index) is int and 0 <= index < len(buffer), "checked byte read")
                        value = buffer[index]
                        context["reads"].append((index, value))
                        COUNTERS["reads"] += 1
                    elif op == "int.cast":
                        value = values[0]
                    elif op == "call":
                        if literal in program:
                            context["internal_calls"].append({"function": literal, "offset": values[1]})
                            COUNTERS["internal_calls"] += 1
                            value = execute(literal, values, depth + 1)
                        else:
                            COUNTERS["provider_calls"] += 1
                            if literal == DELTA:
                                leaf = delta_vm.run(delta_program, DELTA, *values)
                            elif literal == CYC:
                                leaf = cyc_vm.run(cyc_program, CYC, *values)
                            else:
                                raise ValueError("unknown provider")
                            value = leaf["return"]
                            context["provider_calls"].append({
                                "function": literal,
                                "arguments": tuple(v if type(v) is int else {"output_bytes": len(v)} for v in values),
                                "observation": leaf})
                    else:
                        raise ValueError("unvalidated operation")
                    require(type(value) is int and 0 <= value <= LIMITS[typ], "typed full-width result")
                    scope[target] = value
                elif instruction[0] == "branch":
                    condition = scope[instruction[1]]
                    require(condition in (0, 1), "canonical branch result")
                    label, names = instruction[2][0 if condition else 1]
                    supplied = tuple(scope[x] for x in names)
                    break
                else:
                    value = scope[instruction[1]]
                    require(type(value) is int and 0 <= value <= MASK, "complete raw return")
                    return value
        raise ValueError("block fuel")
    result = execute(ENTRY, (sample_view, output_view))
    COUNTERS["returns"] += 1
    return {"return": result, **context}
