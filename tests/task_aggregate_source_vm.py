#!/usr/bin/env python3
"""Isolated aggregate-owner SOURCE interpreter; no machine execution.

This new component derives from the frozen task-slot R2 interpreter. It
interprets existing locked HIA operations; the 24-function subject and both
sets of 260 expected inputs remain external immutable data. The original
task-slot consumer is unchanged. Fuel remains 65536 instructions / 8192
blocks, four active frames, 64 lines per block and 16 parameter words.
Larger text/function inventory bounds describe this separate component.

Views are bounded Python regions with explicit permissions, never guessed
native addresses. Readonly public regions may alias; mutable regions must
be disjoint from all other live public regions. A derived read_range keeps
its root and parent, suspends parent access, and ends inside one block.
Memory/loan offsets in this component are relative to the public root;
copy/fill preflight complete ranges before any access and record each byte.
"""
import json
import re
from types import MappingProxyType

MASK = (1 << 64) - 1
EXPORTS = ("native_task_aggregate_owner_check_v1", "native_task_aggregate_rearm_plan_v1")
NAME = r"[A-Za-z_][A-Za-z_0-9]*"
LIMITS = {"u64": MASK, "usize": MASK, "u32": (1 << 32) - 1, "u8": 255}
WIDTHS = {"u64": 64, "usize": 64, "u32": 32, "u8": 8}
SCALARS = frozenset((*LIMITS, "bool"))
VIEWS = frozenset(("readbuf", "mutbuf"))
SIGNATURES = {
    "native_task_aggregate_owner_check_v1": (("readbuf",), "u64", ("read", "trap")),
    "native_task_aggregate_rearm_plan_v1": (("readbuf", "readbuf", "mutbuf"), "u64", ("read", "write", "trap")),
    "gao_header": (("readbuf",), "bool", ("read", "trap")),
    "gao_config": (("readbuf",), "bool", ("read", "trap")),
    "gao_parent_frame": (("readbuf",), "bool", ("read", "trap")),
    "gao_child_frame": (("readbuf",), "bool", ("read", "trap")),
    "gao_new_frame": (("readbuf", "readbuf"), "bool", ("read", "trap")),
    "gao_phase_normal": (("readbuf",), "bool", ("read", "trap")),
    "gao_phase_child_exit": (("readbuf",), "bool", ("read", "trap")),
    "gao_phase_parent_exit": (("readbuf",), "bool", ("read", "trap")),
    "gao_phase_published": (("readbuf",), "bool", ("read", "trap")),
    "gao_phase_halt": (("readbuf",), "bool", ("read", "trap")),
    "gao_phase": (("readbuf",), "bool", ("read", "trap")),
    "gao_resources": (("readbuf",), "bool", ("read", "trap")),
    "gao_parent_owner": (("readbuf",), "bool", ("read", "trap")),
    "gao_child_owner": (("readbuf",), "bool", ("read", "trap")),
    "gao_accounting": (("readbuf",), "bool", ("read", "trap")),
    "gao_request_tail": (("readbuf", "readbuf"), "bool", ("read", "trap")),
    "gao_read": (("readbuf", "u64"), "u64", ("read", "trap")),
    "tr_rearm_check": (("readbuf", "readbuf"), "u64", ("read", "trap")),
    "tw_ledger_valid": (("readbuf",), "bool", ("read", "trap")),
    "tw_zero": (("readbuf", "u64", "u64"), "bool", ("read", "trap")),
    "tw_read": (("readbuf", "u64"), "u64", ("read", "trap")),
    "tw_write": (("mutbuf", "u64", "u64"), "u32", ("write", "trap")),
}
INSTRUCTION_FUEL = 65536
BLOCK_FUEL = 8192
SOURCE_BOUNDS = {"bytes": 131072, "lines": 4096, "functions": 32,
                 "blocks_per_function": 96, "instructions_per_block": 64,
                 "typed_parameters": 16, "physical_parameters": 16,
                 "public_physical_parameters": 6, "active_frames": 4}
COUNTERS = {"parses": 0, "calls": 0, "returns": 0, "instructions": 0,
            "blocks": 0, "internal_calls": 0, "loads": 0, "stores": 0,
            "loans_started": 0, "loans_ended": 0}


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
        match = re.fullmatch("(" + NAME + r"):(u64|usize|u32|u8|bool|readbuf|mutbuf)", field)
        require(match is not None, "typed scalar/view parameter")
        result.append(match.groups())
    require(len(result) == len({name for name, _ in result}), "unique parameters")
    return tuple(result)


def arguments(text):
    result = tuple(text.split(",")) if text else ()
    require(all(re.fullmatch(NAME, value) for value in result), "argument names")
    return result


class Program:
    """The parser alone constructs deeply immutable, closed instruction data."""
    __slots__ = ("functions", "exports", "source")

    def __init__(self, functions, exports, source):
        frozen = {}
        for name, function in functions.items():
            blocks = {}
            for label, block in function["blocks"].items():
                blocks[label] = MappingProxyType({
                    "parameters": block["parameters"],
                    "instructions": block["instructions"],
                })
            frozen[name] = MappingProxyType({
                "name": name, "parameters": function["parameters"],
                "result": function["result"], "effects": function["effects"],
                "blocks": MappingProxyType(blocks),
            })
        self.functions = MappingProxyType(frozen)
        self.exports = tuple(exports)
        self.source = source


def parse(source, signatures=None, exports=None):
    """Validate text, types, effects, closed SSA, loans, calls and all CFG edges.

    The default contract is the 24 frozen aggregate-owner functions. Explicit
    alternate contracts are for isolated language conformance fixtures only;
    they do not widen this component's opcode, source, ABI or fuel limits.
    """
    COUNTERS["parses"] += 1
    signatures = SIGNATURES if signatures is None else signatures
    exports = EXPORTS if exports is None else exports
    require(type(signatures) is dict and 0 < len(signatures) <= SOURCE_BOUNDS["functions"],
            "bounded explicit function contract")
    require(type(exports) is tuple and exports and len(exports) == len(set(exports)) and
            all(type(x) is str and x in signatures for x in exports), "explicit public contract")
    for name, spec in signatures.items():
        require(type(name) is str and re.fullmatch(NAME, name) is not None and
                type(spec) is tuple and len(spec) == 3, "typed function contract")
        types, result, effects = spec
        require(type(types) is tuple and all(type(t) is str and t in SCALARS | VIEWS for t in types) and
                type(result) is str and result in SCALARS and type(effects) is tuple and
                effects == tuple(e for e in ("read", "write", "trap") if e in effects),
                "closed scalar-result/effect contract")
    require(type(source) is str and source.isascii() and
            0 < len(source) <= SOURCE_BOUNDS["bytes"] and source.endswith("\n"),
            "complete bounded ASCII source")
    lines = source.splitlines()
    require(len(lines) <= SOURCE_BOUNDS["lines"] and tuple(lines[:2]) == (
        "hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf",
        "exports(" + ",".join(exports) + ")"), "exact public profile")
    functions = {}
    function = block = None
    for line in lines[2:]:
        match = re.fullmatch(r"fn (" + NAME + r")\(([^)]*)\) -> \((u64|usize|u32|u8|bool)\) effects\(([^)]*)\) entry\(start\)", line)
        if match:
            require(function is None, "no nested function")
            name, raw_parameters, result, raw_effects = match.groups()
            require(name in signatures and name not in functions, "exact unique functions")
            params = parameters(raw_parameters)
            effects = tuple(raw_effects.split(",")) if raw_effects else ()
            require((tuple(t for _, t in params), result, effects) == signatures[name],
                    "complete argument/result/effect signature")
            function = {"name": name, "parameters": params, "result": result,
                        "effects": effects, "blocks": {}}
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
    require(function is None and tuple(functions) == tuple(signatures),
            "complete exact public/private functions")
    calls = {name: set() for name in functions}
    for function in functions.values():
        definitions = set()
        blocks = function["blocks"]
        require(1 <= len(blocks) <= SOURCE_BOUNDS["blocks_per_function"] and
                "start" in blocks, "bounded function blocks")
        require(blocks["start"]["parameters"] == function["parameters"], "entry binding")
        argument_words = sum(2 if t in VIEWS else 1 for _, t in function["parameters"])
        require(len(function["parameters"]) <= SOURCE_BOUNDS["typed_parameters"] and
                argument_words <= SOURCE_BOUNDS["physical_parameters"],
                "compiler typed and physical function caps")
        if function["name"] in exports:
            require(argument_words <= SOURCE_BOUNDS["public_physical_parameters"],
                    "qualified six-word public boundary")
        for block in blocks.values():
            require(len(block["parameters"]) <= SOURCE_BOUNDS["typed_parameters"] and
                    sum(2 if typ in VIEWS else 1 for _, typ in block["parameters"]) <=
                    SOURCE_BOUNDS["physical_parameters"], "compiler block parameter caps")
            scope = dict(block["parameters"])
            require(definitions.isdisjoint(scope), "function-wide SSA block parameters")
            definitions.update(scope)
            caps = {name: {"root": name, "parent": None, "type": typ}
                    for name, typ in block["parameters"] if typ in VIEWS}
            require(1 <= len(block["lines"]) <= SOURCE_BOUNDS["instructions_per_block"],
                    "bounded instructions")
            code = []

            def value_type(name):
                require(name in scope, "block-local SSA operand")
                typ = scope[name]
                require(typ not in VIEWS or name in caps, "live view operand")
                return typ

            def children(name):
                return [x for x, cap in caps.items() if cap["parent"] == name]

            def access(name, mutable=False):
                typ = value_type(name)
                require(typ == "mutbuf" if mutable else typ in VIEWS,
                        "declared view permission")
                require(not children(name), "parent suspended until all child loans end")

            def end_block():
                require(all(cap["parent"] is None for cap in caps.values()),
                        "all derived loans end inside their block")

            def check_aliases(names, formal_types):
                seen = []
                for name, typ in zip(names, formal_types):
                    if typ in VIEWS:
                        access(name, typ == "mutbuf")
                        root = caps[name]["root"]
                        require(all(root != old_root or
                                    (typ == "readbuf" and old_typ == "readbuf")
                                    for old_root, old_typ in seen),
                                "no aliased exclusive call or edge arguments")
                        seen.append((root, typ))

            def edge(target, raw_args):
                args = arguments(raw_args)
                require(target in blocks and target != "start", "known non-entry edge")
                formal = tuple(t for _, t in blocks[target]["parameters"])
                require(tuple(value_type(x) for x in args) == formal, "all edge types")
                resources = tuple(x for x, t in zip(args, formal) if t in VIEWS)
                require(len(resources) == len(set(resources)), "no duplicate capability across edge")
                check_aliases(args, formal)
                return target, args

            for index, line in enumerate(block["lines"]):
                last = index == len(block["lines"]) - 1
                match = re.fullmatch("(" + NAME + r"):(u64|usize|u32|u8|bool|readbuf|mutbuf) = ([a-z._]+)\(([^)]*)\)(?: (\{.*\}))?", line)
                if match:
                    require(not last, "assignment requires terminal")
                    name, typ, op, raw_args, raw_annotation = match.groups()
                    args = arguments(raw_args)
                    require(name not in scope, "fresh block-local SSA result")
                    types = tuple(value_type(x) for x in args)
                    literal = None
                    if op == "const":
                        obj = annotation(raw_annotation)
                        require(not args and typ in SCALARS and type(obj) is dict and
                                set(obj) == {"value"}, "constant annotation")
                        literal = obj["value"]
                        require((type(literal) is bool if typ == "bool" else
                                 type(literal) is int and 0 <= literal <= LIMITS[typ]),
                                "exactly typed scalar constant")
                    elif op in ("int.add.wrap", "int.sub.wrap", "int.mul.wrap"):
                        require(raw_annotation is None and typ in LIMITS and
                                types == (typ, typ), "same-width wrapping arithmetic")
                    elif op in ("int.shl.checked", "int.shr.checked"):
                        require(raw_annotation is None and typ in LIMITS and
                                types == (typ, typ), "same-width checked shift")
                        require("trap" in function["effects"], "checked shift effect")
                    elif op in ("bit.and", "bit.or"):
                        require(raw_annotation is None and typ in LIMITS and
                                types == (typ, typ), "same-width bit operation")
                    elif op in ("bool.and", "bool.or"):
                        require(raw_annotation is None and typ == "bool" and
                                types == ("bool", "bool"), "exact boolean operation")
                    elif op in ("compare.eq", "compare.ne", "compare.lt", "compare.le", "compare.gt", "compare.ge"):
                        allowed = LIMITS if op not in ("compare.eq", "compare.ne") else SCALARS
                        require(raw_annotation is None and typ == "bool" and len(types) == 2 and
                                types[0] == types[1] and types[0] in allowed,
                                "same-width comparison with boolean result")
                    elif op == "select":
                        require(raw_annotation is None and typ in SCALARS and
                                types == ("bool", typ, typ), "typed scalar selection")
                    elif op == "buffer.len":
                        require(raw_annotation is None and typ == "usize" and
                                types in (("readbuf",), ("mutbuf",)), "view extent metadata")
                    elif op == "buffer.load":
                        require(raw_annotation is None and typ == "u8" and
                                types in (("readbuf", "usize"), ("mutbuf", "usize")),
                                "typed byte load")
                        require({"read", "trap"} <= set(function["effects"]), "byte load effects")
                        access(args[0])
                    elif op == "int.cast":
                        require(typ in LIMITS and len(types) == 1 and types[0] in LIMITS and
                                annotation(raw_annotation) == {"mode": "wrap"},
                                "unsigned wrapping cast")
                    elif op in ("borrow.read", "borrow.read_range"):
                        expected = (("readbuf",), ("mutbuf",)) if op == "borrow.read" else (
                            ("readbuf", "usize", "usize"), ("mutbuf", "usize", "usize"))
                        require(raw_annotation is None and typ == "readbuf" and
                                types in expected, "whole readonly reborrow" if op == "borrow.read"
                                else "typed readonly range reborrow")
                        require(op == "borrow.read" or "trap" in function["effects"],
                                "range reborrow requires trap effect")
                        origin = args[0]
                        ancestors = {origin}
                        cursor = origin
                        while caps[cursor]["parent"] is not None:
                            cursor = caps[cursor]["parent"]
                            require(cursor not in ancestors and cursor in caps, "acyclic loan parents")
                            ancestors.add(cursor)
                        root = caps[origin]["root"]
                        require(not any(cap["root"] == root and other not in ancestors and
                                        cap["type"] == "mutbuf" for other, cap in caps.items()),
                                "readonly borrow excludes other exclusive loans")
                        caps[name] = {"root": root, "parent": origin, "type": "readbuf"}
                    elif op == "call":
                        call = annotation(raw_annotation)
                        require(type(call) is dict and set(call) == {"function"}, "named call annotation")
                        literal = call["function"]
                        require(type(literal) is str and literal in signatures, "known local callee")
                        formal, result, effects = signatures[literal]
                        require(typ == result and types == formal, "complete typed call")
                        require(set(effects) <= set(function["effects"]), "call effect inclusion")
                        check_aliases(args, formal)
                        calls[function["name"]].add(literal)
                    else:
                        raise ValueError("operation outside this existing-language subset")
                    require(name not in definitions, "function-wide SSA instruction result")
                    definitions.add(name)
                    scope[name] = typ
                    code.append(("assign", name, typ, op, args, literal))
                    continue
                match = re.fullmatch(r"_ = loan.end\(([^)]*)\)", line)
                if match:
                    require(not last, "loan end precedes terminal")
                    args = arguments(match.group(1))
                    require(len(args) == 1 and value_type(args[0]) in VIEWS, "one live loan")
                    name = args[0]
                    require(caps[name]["parent"] is not None, "callee cannot end a formal loan")
                    require(not children(name), "end children before their parent")
                    del caps[name]
                    code.append(("loan_end", name))
                    continue
                match = re.fullmatch(r"_ = buffer.store\(([^)]*)\)", line)
                if match:
                    require(not last and {"write", "trap"} <= set(function["effects"]),
                            "store effects and terminal")
                    args = arguments(match.group(1))
                    require(tuple(value_type(x) for x in args) == ("mutbuf", "usize", "u8"),
                            "typed byte store")
                    access(args[0], True)
                    code.append(("store", args))
                    continue
                match = re.fullmatch(r"_ = buffer\.(copy_range|fill_range)\(([^)]*)\)", line)
                if match:
                    op, raw_args = match.groups()
                    args = arguments(raw_args)
                    types = tuple(value_type(x) for x in args)
                    require(not last and {"write", "trap"} <= set(function["effects"]),
                            "range write effects and terminal")
                    if op == "copy_range":
                        require("read" in function["effects"] and
                                types == ("mutbuf", "readbuf", "usize", "usize", "usize"),
                                "typed distinct-root range copy")
                        access(args[0], True)
                        access(args[1])
                        require(caps[args[0]]["root"] != caps[args[1]]["root"],
                                "range copy requires distinct capability roots")
                    else:
                        require(types == ("mutbuf", "usize", "usize", "u8"),
                                "typed range fill")
                        access(args[0], True)
                    code.append((op, args))
                    continue
                match = re.fullmatch("branch (" + NAME + ") (" + NAME + r")\(([^)]*)\) (" + NAME + r")\(([^)]*)\)", line)
                if match:
                    condition, yes, yes_args, no, no_args = match.groups()
                    require(last and value_type(condition) == "bool", "terminal boolean branch")
                    end_block()
                    code.append(("branch", condition, (edge(yes, yes_args), edge(no, no_args))))
                    continue
                match = re.fullmatch("jump (" + NAME + r")\(([^)]*)\)", line)
                if match:
                    require(last, "terminal jump")
                    end_block()
                    code.append(("jump", edge(*match.groups())))
                    continue
                match = re.fullmatch(r"ret\((" + NAME + r")\)", line)
                if match:
                    require(last and value_type(match.group(1)) == function["result"],
                            "exact scalar return type")
                    end_block()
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
    reached_functions = set()
    def frames(name, stack):
        require(name not in stack, "acyclic local calls")
        require(len(stack) < SOURCE_BOUNDS["active_frames"], "four-frame static call bound")
        reached_functions.add(name)
        return max([len(stack) + 1] + [frames(child, (*stack, name)) for child in calls[name]])
    for name in exports:
        frames(name, ())
    require(reached_functions == set(functions), "no unreachable private functions")
    return Program(functions, exports, source)


class RootView:
    """Explicit external region; backing identity plus ranges prove disjointness."""
    __slots__ = ("backing", "offset", "length", "readonly")

    def __init__(self, backing, offset=0, length=None, readonly=False):
        require(type(backing) in (bytes, bytearray), "owned Python byte backing")
        length = len(backing) - offset if length is None else length
        require(type(offset) is int and type(length) is int and
                len(backing) <= MASK and 0 <= offset <= len(backing) and
                0 <= length <= len(backing) - offset,
                "complete external region bounds")
        require(type(readonly) is bool and (readonly or type(backing) is bytearray),
                "explicit external permission")
        self.backing, self.offset, self.length, self.readonly = backing, offset, length, readonly


class _View:
    __slots__ = ("root", "backing", "offset", "length", "readonly", "parent",
                 "upstream", "children", "active", "frame", "loan_id")

    def __init__(self, root, backing, offset, length, readonly, frame,
                 parent=None, upstream=None, loan_id=None):
        self.root, self.backing, self.offset, self.length = root, backing, offset, length
        self.readonly, self.frame = readonly, frame
        self.parent, self.upstream, self.loan_id = parent, upstream, loan_id
        self.children, self.active = [], True

    def alive(self):
        require(self.active, "live runtime capability")
        if self.parent is not None:
            self.parent.alive()
        if self.upstream is not None:
            self.upstream.alive()

    def access(self, mutable=False):
        self.alive()
        require(not self.children, "runtime parent suspended until all child loans end")
        require(not mutable or not self.readonly, "runtime readonly store/call refusal")


def checked_value(value, typ):
    if typ in VIEWS:
        require(type(value) is _View, "interpreted view capability")
        value.alive()
        require(typ == "readbuf" or not value.readonly, "declared view permission")
    elif typ == "bool":
        require(type(value) is bool, "exact canonical boolean")
    else:
        require(typ in LIMITS and type(value) is int and 0 <= value <= LIMITS[typ],
                "exact typed unsigned scalar")
    return value


def _disjoint(values, types):
    seen = []
    for value, typ in zip(values, types):
        if typ in VIEWS:
            if type(value) is _View:
                value.access(typ == "mutbuf")
            for other, other_typ in seen:
                overlap = value.backing is other.backing and value.length > 0 and other.length > 0 and (
                    value.offset < other.offset + other.length and
                    other.offset < value.offset + value.length)
                require(not overlap or (typ == "readbuf" and other_typ == "readbuf"),
                        "runtime exclusive roots overlap")
            seen.append((value, typ))


def _range(view, offset, size):
    """Check extent subtraction and representable derived index, including empty."""
    require(type(offset) is int and type(size) is int and
            0 <= offset <= MASK and 0 <= size <= MASK and
            offset <= view.length and size <= view.length - offset,
            "complete checked range bounds")
    require(view.offset <= MASK - offset, "derived region index does not wrap")


def run(program, entry, *args, fuel=None, block_fuel=None, trace=False):
    require(type(program) is Program and type(entry) is str and entry in program.exports,
            "parsed declared public entry")
    function = program.functions[entry]
    types = tuple(t for _, t in function["parameters"])
    require(len(args) == len(types), "complete public argument count")
    supplied_args = []
    for index, (value, typ) in enumerate(zip(args, types)):
        if typ in VIEWS:
            if type(value) in (bytes, bytearray):
                value = RootView(value, readonly=(typ == "readbuf"))
            require(type(value) is RootView, "explicit complete public byte region")
            require(type(value.backing) in (bytes, bytearray) and
                    type(value.offset) is int and type(value.length) is int and
                    0 <= value.offset <= len(value.backing) and
                    0 <= value.length <= len(value.backing) - value.offset and
                    type(value.readonly) is bool, "fresh root region validation")
            require(typ == "readbuf" or
                    (not value.readonly and type(value.backing) is bytearray),
                    "mutable public backing permission")
            value = _View(index, value.backing, value.offset, value.length,
                          typ == "readbuf", frame=None)
        supplied_args.append(checked_value(value, typ))
    _disjoint(supplied_args, types)
    limit = INSTRUCTION_FUEL if fuel is None else fuel
    block_limit = BLOCK_FUEL if block_fuel is None else block_fuel
    require(type(limit) is int and 0 < limit <= INSTRUCTION_FUEL,
            "bounded requested instruction fuel")
    require(type(block_limit) is int and 0 < block_limit <= BLOCK_FUEL,
            "bounded requested block fuel")
    require(type(trace) is bool, "explicit trace flag")
    COUNTERS["calls"] += 1
    context = {"instructions": 0, "blocks": 0, "loads": [], "stores": [],
               "memory_events": [], "loan_events": [], "block_visits": {},
               "active_frames_max": 0, "loans_started": 0, "loans_ended": 0,
               "instruction_fuel": limit, "block_fuel": block_limit,
               "root_lengths": {str(i): v.length for i, v in enumerate(supplied_args)
                                if type(v) is _View}}

    def root_offset(view, offset):
        absolute = view.offset + offset
        origin = supplied_args[view.root]
        require(origin.backing is view.backing and
                origin.offset <= absolute <= origin.offset + origin.length,
                "preserved public root origin")
        return absolute - origin.offset

    def execute(name, values, depth):
        require(type(depth) is int and 0 <= depth < SOURCE_BOUNDS["active_frames"] and
                name in program.functions, "four frames with shared transitive fuel")
        function = program.functions[name]
        require(len(values) == len(function["parameters"]), "function arity")
        types = tuple(t for _, t in function["parameters"])
        for value, typ in zip(values, types):
            checked_value(value, typ)
        _disjoint(values, types)
        frame = object()
        formals = []
        for value, typ in zip(values, types):
            formals.append(_View(value.root, value.backing, value.offset, value.length,
                                 typ == "readbuf", frame, upstream=value)
                           if typ in VIEWS else value)
        local_loans = []
        context["active_frames_max"] = max(context["active_frames_max"], depth + 1)
        label, supplied = "start", tuple(formals)
        for _ in range(block_limit + 1):
            block = function["blocks"][label]
            require(len(supplied) == len(block["parameters"]), "block arity")
            scope = {n: checked_value(v, t) for (n, t), v in zip(block["parameters"], supplied)}
            _disjoint(supplied, tuple(t for _, t in block["parameters"]))
            if trace:
                context.setdefault("block_states", []).append({
                    "block": name + ":" + label,
                    "scalars": {n: v for (n, typ), v in zip(block["parameters"], supplied)
                                if typ not in VIEWS}})
            context["blocks"] += 1
            COUNTERS["blocks"] += 1
            require(context["blocks"] <= block_limit, "transitive block fuel")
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
                        value = (operands[0] + operands[1]) & LIMITS[typ]
                    elif op == "int.sub.wrap":
                        value = (operands[0] - operands[1]) & LIMITS[typ]
                    elif op == "int.mul.wrap":
                        value = (operands[0] * operands[1]) & LIMITS[typ]
                    elif op in ("int.shl.checked", "int.shr.checked"):
                        require(0 <= operands[1] < WIDTHS[typ], "checked declared-width shift")
                        value = ((operands[0] << operands[1]) & LIMITS[typ]) if op == "int.shl.checked" else operands[0] >> operands[1]
                    elif op == "bit.and":
                        value = operands[0] & operands[1]
                    elif op == "bit.or":
                        value = operands[0] | operands[1]
                    elif op == "bool.and":
                        value = operands[0] and operands[1]
                    elif op == "bool.or":
                        value = operands[0] or operands[1]
                    elif op == "compare.eq":
                        value = operands[0] == operands[1]
                    elif op == "compare.ne":
                        value = operands[0] != operands[1]
                    elif op == "compare.lt":
                        value = operands[0] < operands[1]
                    elif op == "compare.le":
                        value = operands[0] <= operands[1]
                    elif op == "compare.gt":
                        value = operands[0] > operands[1]
                    elif op == "compare.ge":
                        value = operands[0] >= operands[1]
                    elif op == "select":
                        value = operands[1] if operands[0] else operands[2]
                    elif op == "buffer.len":
                        operands[0].alive()
                        value = operands[0].length
                    elif op == "buffer.load":
                        view, offset = operands
                        view.access()
                        require(type(offset) is int and 0 <= offset < view.length,
                                "checked byte load")
                        value = view.backing[view.offset + offset]
                        public_offset = root_offset(view, offset)
                        context["loads"].append((name, view.root, public_offset, value))
                        context["memory_events"].append(("load", view.root, public_offset, value))
                        COUNTERS["loads"] += 1
                    elif op == "int.cast":
                        value = operands[0] & LIMITS[typ]
                    elif op in ("borrow.read", "borrow.read_range"):
                        parent = operands[0]
                        parent.alive()
                        offset, size = (0, parent.length) if op == "borrow.read" else operands[1:]
                        _range(parent, offset, size)
                        context["loans_started"] += 1
                        COUNTERS["loans_started"] += 1
                        loan_id = context["loans_started"]
                        value = _View(parent.root, parent.backing, parent.offset + offset, size,
                                      True, frame, parent=parent, loan_id=loan_id)
                        parent.children.append(value)
                        local_loans.append(value)
                        ancestor = parent
                        while ancestor.loan_id is None and ancestor.upstream is not None:
                            ancestor = ancestor.upstream
                        context["loan_events"].append((op, loan_id,
                            ancestor.loan_id, parent.root, root_offset(parent, offset), size, key))
                    elif op == "call":
                        COUNTERS["internal_calls"] += 1
                        value = execute(literal, operands, depth + 1)
                    else:
                        raise ValueError("unvalidated operation")
                    scope[target] = checked_value(value, typ)
                elif kind == "loan_end":
                    view = scope[instruction[1]]
                    view.alive()
                    require(view.frame is frame and view.parent is not None and
                            not view.children, "end only this frame's childless local loan")
                    view.parent.children.remove(view)
                    view.active = False
                    context["loans_ended"] += 1
                    COUNTERS["loans_ended"] += 1
                    context["loan_events"].append(("loan.end", view.loan_id, key))
                    del scope[instruction[1]]
                elif kind == "store":
                    view, offset, value = (scope[n] for n in instruction[1])
                    view.access(True)
                    require(type(offset) is int and 0 <= offset < view.length,
                            "checked byte store")
                    checked_value(value, "u8")
                    view.backing[view.offset + offset] = value
                    public_offset = root_offset(view, offset)
                    context["stores"].append((view.root, public_offset, value))
                    context["memory_events"].append(("store", view.root, public_offset, value))
                    COUNTERS["stores"] += 1
                elif kind in ("copy_range", "fill_range"):
                    operands = tuple(scope[n] for n in instruction[1])
                    destination = operands[0]
                    destination.access(True)
                    if kind == "copy_range":
                        source, dst_offset, src_offset, size = operands[1:]
                        source.access()
                        require(destination.root != source.root,
                                "runtime range copy requires distinct roots")
                        _range(destination, dst_offset, size)
                        _range(source, src_offset, size)
                    else:
                        dst_offset, size, byte = operands[1:]
                        checked_value(byte, "u8")
                        _range(destination, dst_offset, size)
                    # All bounds, permissions and root checks precede the first
                    # byte access. One HIA operation is charged; every copied
                    # or filled byte is still an ordered memory observation.
                    for index in range(size):
                        if kind == "copy_range":
                            byte = source.backing[source.offset + src_offset + index]
                            at = root_offset(source, src_offset + index)
                            context["loads"].append((name, source.root, at, byte))
                            context["memory_events"].append(("load", source.root, at, byte))
                            COUNTERS["loads"] += 1
                        destination.backing[destination.offset + dst_offset + index] = byte
                        at = root_offset(destination, dst_offset + index)
                        context["stores"].append((destination.root, at, byte))
                        context["memory_events"].append(("store", destination.root, at, byte))
                        COUNTERS["stores"] += 1
                elif kind in ("branch", "jump"):
                    require(not any(v.active for v in local_loans),
                            "runtime derived loans cannot cross blocks")
                    if kind == "branch":
                        condition = checked_value(scope[instruction[1]], "bool")
                        label, names = instruction[2][0 if condition else 1]
                    else:
                        label, names = instruction[1]
                    supplied = tuple(scope[n] for n in names)
                    break
                else:
                    require(kind == "return", "known terminal")
                    require(not any(v.active for v in local_loans),
                            "runtime local loans closed before return")
                    result = checked_value(scope[instruction[1]], function["result"])
                    for view in formals:
                        if type(view) is _View:
                            require(not view.children, "all formal children closed")
                            view.active = False
                    return result
            else:
                raise ValueError("unterminated block")
        raise ValueError("local block fuel")
    result = execute(entry, tuple(supplied_args), 0)
    require(context["loans_started"] == context["loans_ended"], "balanced ordinary-return loans")
    COUNTERS["returns"] += 1
    return {"return": result, "active_loans_final": 0, **context}
