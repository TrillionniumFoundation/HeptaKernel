#!/usr/bin/env python3
"""Review one frozen saved anon-outline source-model run as ordinary data only.

DRAFT: ACTUAL_PINS is deliberately None. The entry refuses before opening
evidence, parsing selected Python nodes, or constructing arithmetic fixtures.
No original HIA parser, Machine, source-model driver, native subject or subprocess is
ever loaded or called. Only fixed pure fixture/enumeration AST nodes may run
after a separately reviewed pin revision binds completed original evidence.
"""
from __future__ import annotations
import argparse
import ast
import base64
import builtins
from collections import Counter
import gzip
import hashlib
import json
from pathlib import Path
import random
import re
import stat
import struct
import sys
import tarfile

ACTUAL_PINS = None
# A later reviewed source-only revision must supply exact bytes/sha256/git_blob
# for every following saved file; there is no CLI/config bypass for these pins.
ACTUAL_ROLES = (
    "ci_report", "model_report", "trace", "driver_stdout", "driver_stderr",
    "fixture_inventory", "fixture_selection", "run_api", "job_observation",
    "job_log", "archive_manifest", "archive",
)
RUN_ID = 49974611186
JOB_ID = 154040867313
SOURCE_COMMIT = "2a0788642b5008fb6473a0cf147da8b4589dee70"
REPOSITORY = "TrillionniumFoundation/HeptaKernel"
BRANCH = "codex/hia-shared-vm-8180"
SELF_PATH = "tools/review_saved_anon_map_outlined_model.py"
DRIVER = "tools/check_disk_init_anon_map_outlined_source.py"
RUNNER = "tools/check_disk_init_anon_map_outlined_model_ci.py"
WORKFLOW = ".github/workflows/anon-map-outlined-source-model.yml"
MANIFEST = "validation/anon-map-outlined-source-8180/delivery-manifest.json"
PREFIX = "validation/anon-map-outlined-source-8180/inputs/"
CORE = PREFIX + "tools/check_mm_policy_source_model.py"
FIXTURE = PREFIX + "tests/test_disk_init_anon_model.py"
OLD_SOURCE = PREFIX + "src/disk_init_anon_map.hepta"
NEW_SOURCE = "src/disk_init_anon_map_outlined.hepta"
EXPORT = "native_disk_init_anon_map"
MANIFEST_ID = {
    "bytes": 7619, "sha256": "5c26c502230db573a57a88f5368c01e46c95263d6dd69b7d17624911fc3ef899",
    "git_blob": "3a54f390eb1584719c3e176a8d01554921c2d7e6",
}
OBSERVERS = {
    DRIVER: {"bytes": 56419, "sha256": "cd43315cabd2dca41802a79f97b0a62e2fc4118da8bd03c0e1923dc7f941f497",
             "git_blob": "ba2b3d4e1ed5826b21d52344b65d5ef21869cd78"},
    RUNNER: {"bytes": 15904, "sha256": "61bd33d4aa1503992e158f980fb10553c0df2e39f526bd60cc79e62ffbcf2ff4",
             "git_blob": "ac2de9c96f67dfbf3850f9770588b4902b3b2515"},
    WORKFLOW: {"bytes": 3176, "sha256": "a71035ef2ab0b983931ee4cc63a43c1518bde6f24166cf5e9a40ad2772600c4a",
               "git_blob": "44ec02ffea6b16d5d9e8ee655ec08eefb60a91cb"},
}
CORE_GIT = "17640f77dd5ccaeb1a67042ca2006145cf1b286d"
FIXTURE_GIT = "8fb9d238776a1fb41c13445e990dffea1c3335b6"
CONSTANTS = ("U64", "PAGE", "VA", "WINDOW", "LOW", "HIGH", "MAGIC", "NX",
             "SEED", "MAP_PHASE", "PROTECT_PHASE", "MAP_BITS", "PROTECT_BITS")
PURE_FUNCTIONS = ("words", "word", "book", "decode_book", "admit", "transition",
                  "map_model", "pattern", "admission_cases")
ENUMERATORS = ("projected_transition_cases", "additional_boundaries", "projected_histories")
LABELS = ("request", "reply", "state")
VARIANTS = ("original", "outlined")
GUARD = 32
EVENT = struct.Struct("<BBHBB")
MAX_CASES = 3000
MAX_EVENTS_PER_CALL = 250000
MAX_RAW_TRACE_BYTES = 1024 * 1024 * 1024
MAX_METADATA_BYTES = 32 * 1024 * 1024


def need(ok, message):
    if not ok:
        raise ValueError(message)


def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest()}


def exact_json(raw):
    def pairs(values):
        result = {}
        for key, value in values:
            need(key not in result, "duplicate JSON key")
            result[key] = value
        return result
    return json.loads(raw, object_pairs_hook=pairs,
                      parse_constant=lambda value: (_ for _ in ()).throw(ValueError("nonfinite JSON")))


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode("ascii")


def regular(path):
    info = path.lstat()
    need(stat.S_ISREG(info.st_mode) and not path.is_symlink(), "regular saved file: " + str(path))
    return info


def safe_path(root, name):
    need(type(name) is str and name and not Path(name).is_absolute()
         and all(part not in ("", ".", "..") for part in name.split("/")), "safe fixed relative name")
    path = root / name
    need(path.resolve().is_relative_to(root), "saved input outside root")
    for parent in path.parents:
        if parent == root:
            break
        need(not parent.is_symlink(), "no saved symlink parent")
    return path


def file_identity(path):
    info = regular(path)
    size = info.st_size
    sha = hashlib.sha256()
    git = hashlib.sha1(b"blob " + str(size).encode("ascii") + b"\0")
    count = 0
    with path.open("rb") as stream:
        while True:
            block = stream.read(1024 * 1024)
            if not block:
                break
            count += len(block)
            sha.update(block)
            git.update(block)
    need(count == size and regular(path).st_size == size, "stable complete file extent")
    return {"bytes": count, "sha256": sha.hexdigest(), "git_blob": git.hexdigest()}


def read_bytes(path, expected=None):
    bound = expected["bytes"] if expected is not None else MAX_METADATA_BYTES
    need(regular(path).st_size <= bound, "bounded original pinned or supporting input")
    raw = path.read_bytes()
    observed = identity(raw)
    if expected is not None:
        need(observed == expected, "complete original identity: " + str(path))
    return raw


def inventory(root):
    rows = {}
    for path in sorted(root.rglob("*")):
        need(not path.is_symlink(), "no evidence symlink")
        if path.is_dir():
            continue
        info = regular(path)
        name = path.relative_to(root).as_posix()
        rows[name] = {**file_identity(path), "mode": stat.S_IMODE(info.st_mode)}
    return rows


def without_mode(row):
    return {key: row[key] for key in ("bytes", "sha256", "git_blob")}


def write_checked(path, raw):
    created = False
    try:
        with path.open("xb") as stream:
            created = True
            need(stream.write(raw) == len(raw), "full new review receipt write")
        path.chmod(0o600)
        need(path.read_bytes() == raw, "whole new review receipt readback")
    except BaseException:
        if created:
            path.unlink(missing_ok=True)
        raise


def bind_saved_sources(run_root, ci, model):
    saved = {MANIFEST: read_bytes(safe_path(run_root / "inputs", MANIFEST), MANIFEST_ID)}
    manifest = exact_json(saved[MANIFEST])
    need(manifest["schema"] == "heptakernel.anon-map-outlined-source-delivery.v1"
         and manifest["status"] == "SOURCE_ONLY_REMOTE_BYTES_FROZEN"
         and manifest["file_count"] == 17 and manifest["total_bytes"] == 469192,
         "original frozen source catalogue")
    expected = {MANIFEST: MANIFEST_ID}
    for row in manifest["files"]:
        name = row["path"]
        need(name not in expected, "unique source catalogue")
        expected[name] = without_mode(row)
    need(len(expected) == 18, "eighteen original model source inputs")
    expected.update(OBSERVERS)
    need(len(expected) == 21 and ci["source_input_count"] == 21, "exact CI source closure")
    need(set(ci["inputs"]) == set(expected), "exact reported CI input names")
    for name, expected_id in expected.items():
        raw = read_bytes(safe_path(run_root / "inputs", name), expected_id)
        need(ci["inputs"][name] == expected_id, "original CI input identity")
        saved[name] = raw
    need(identity(saved[CORE])["git_blob"] == CORE_GIT
         and identity(saved[FIXTURE])["git_blob"] == FIXTURE_GIT
         and identity(saved[OLD_SOURCE])["git_blob"] == "0d384efbc7d92e1ff6ffbcada1fb5be83343c2ce"
         and identity(saved[NEW_SOURCE])["git_blob"] == "e2cf73ce9483e83217d7f3c8ba77aae2612fb275",
         "fixed model/source roles")
    model_sources = {name: row for name, row in expected.items()
                     if name not in (DRIVER, RUNNER, WORKFLOW)}
    need(len(model_sources) == 18 and model["source_inputs"] == model_sources
         and model["source_input_count"] == 19
         and model["driver"] == {"path": DRIVER, **OBSERVERS[DRIVER]},
         "model input/driver closure distinct from CI closure")
    for name in (*model_sources, DRIVER):
        need(read_bytes(safe_path(run_root / "model" / "inputs", name), expected[name]) == saved[name],
             "whole CI/model input snapshot equality")
    return saved, expected, model_sources


def select_pure_nodes(raw, origin, constants, functions):
    """Only pinned arithmetic fixture nodes; never select imports or classes."""
    tree = ast.parse(raw.decode("ascii"), filename=origin)
    lines = raw.splitlines(keepends=True)
    chosen, rows, got_constants, got_functions = [], [], set(), set()
    for node in tree.body:
        name = None
        if (isinstance(node, ast.Assign) and len(node.targets) == 1
                and isinstance(node.targets[0], ast.Name) and node.targets[0].id in constants):
            name = node.targets[0].id
            need(name not in got_constants, "unique selected pure constant")
            got_constants.add(name)
        elif isinstance(node, ast.FunctionDef) and node.name in functions:
            name = node.name
            need(name not in got_functions and not node.decorator_list, "unique plain pure function")
            got_functions.add(name)
        if name is not None:
            for inner in ast.walk(node):
                need(not isinstance(inner, (ast.Import, ast.ImportFrom, ast.ClassDef)),
                     "no imports/classes inside selected pure nodes")
                if isinstance(inner, ast.Name):
                    need(inner.id not in {"eval", "exec", "compile", "__import__", "open",
                                          "globals", "locals", "getattr", "setattr", "delattr"},
                         "no ambient execution/file hook in pure nodes")
            chosen.append(node)
            rows.append({"name": name, "kind": type(node).__name__,
                         "first_line": node.lineno, "last_line": node.end_lineno,
                         "source_segment": identity(b"".join(lines[node.lineno - 1:node.end_lineno]))})
    need(got_constants == set(constants) and got_functions == set(functions),
         "exact pure-node selection")
    return ast.Module(body=chosen, type_ignores=[]), rows


def arithmetic_namespace(saved):
    need(identity(saved[FIXTURE])["git_blob"] == FIXTURE_GIT
         and identity(saved[DRIVER]) == OBSERVERS[DRIVER], "fixed pure-node source bytes")
    tree, selection = select_pure_nodes(saved[FIXTURE], FIXTURE, CONSTANTS, PURE_FUNCTIONS)
    names = ("int", "str", "bytes", "bytearray", "list", "tuple", "set", "dict", "range",
             "len", "any", "all", "next", "min", "max", "enumerate", "zip",
             "sorted", "AssertionError")
    namespace = {"__builtins__": {name: getattr(builtins, name) for name in names},
                 "__name__": "_saved_anon_arithmetic_only", "struct": struct}
    exec(compile(tree, FIXTURE, "exec", dont_inherit=True, optimize=0), namespace)
    need(namespace["LOW"] == 0xC01000 and namespace["HIGH"] == 0x4000000
         and namespace["VA"] == 0x40200000 and namespace["SEED"] == 2026121208,
         "unchanged arithmetic fixture constants")
    enumerators, enumerator_rows = select_pure_nodes(saved[DRIVER], DRIVER, (), ENUMERATORS)
    namespace["random"] = random
    namespace["require"] = need
    namespace["identity"] = identity
    exec(compile(enumerators, DRIVER, "exec", dont_inherit=True, optimize=0), namespace)
    return namespace, selection, enumerator_rows


class ExpectedCases:
    """Mathematical fixture collector. No subject, model or provider field exists."""
    def __init__(self, namespace):
        self.f = namespace
        self.cases, self.histories, self.names = [], [], set()

    def check(self, kind, name, request, before, *, reply_size=None, phase="contract", lifetime=None):
        need(kind == "map" and type(name) is str and name not in self.names
             and len(self.cases) < MAX_CASES, "unique bounded map-only math case")
        self.names.add(name)
        length = 32 if reply_size is None else reply_size
        need(type(request) is bytes and type(before) is bytes
             and type(length) is int and 0 <= length <= 64
             and len(request) <= 4096 and len(before) <= 4096, "original finite root domains")
        reply = self.f["pattern"](length, 0xA7)
        status, after_reply, after_state = self.f["map_model"](request, reply, before)
        need(type(status) is int and 0 <= status < (1 << 32)
             and len(after_reply) == length and len(after_state) == len(before), "pure oracle result")
        self.cases.append({"name": name, "phase": phase, "lifetime": lifetime,
                           "roots": (request, reply, before),
                           "expected_status": status,
                           "expected_roots": (request, after_reply, after_state)})
        return status, after_reply, after_state


def expected_inventory(namespace):
    result = ExpectedCases(namespace)
    namespace["admission_cases"](result)
    for name in ENUMERATORS:
        namespace[name](result)
    need(0 < len(result.cases) <= MAX_CASES and len(result.histories) == 6, "original inventory bounds")
    rows = [{"index": index + 1, "name": case["name"], "phase": case["phase"],
             "lifetime": case["lifetime"], "root_lengths": [len(value) for value in case["roots"]],
             "before_payloads": [value.hex() for value in case["roots"]],
             "expected_status": case["expected_status"],
             "expected_after_payloads": [value.hex() for value in case["expected_roots"]]}
            for index, case in enumerate(result.cases)]
    plan = {"schema": "heptakernel.anon-map-outlined-fixture-inventory.v1",
            "cases": rows, "histories": result.histories,
            "ordinary_case_count": len(rows), "planned_alias_attempts": 6}
    return result, plan


def text_topology(raw):
    """Count fixed source labels/ops/edges as text; never evaluate an HIA value."""
    text = raw.decode("ascii")
    need(text.startswith("hia-asm.v1 hepta.hia.program.link-views.v1 selfhost_elf\n"
                         "exports(" + EXPORT + ")\n"), "fixed closed textual header")
    functions, blocks, current_function, current_block = {}, {}, None, None
    for line in text.splitlines()[2:]:
        match = re.fullmatch(r"fn (\w+)\(.*\) -> \(\w+\) effects\([^)]*\) entry\((\w+)\)", line)
        if match:
            need(current_function is None and match[1] not in functions, "text function partition")
            current_function = match[1]
            functions[current_function] = {"entry": current_function + "." + match[2]}
            continue
        if line == "end":
            need(current_function is not None and current_block is not None
                 and blocks[current_block]["term"] is not None, "text function extent")
            current_function, current_block = None, None
            continue
        match = re.fullmatch(r"block (\w+)\([^)]*\)", line)
        if match:
            need(current_function is not None and (current_block is None or
                 blocks[current_block]["term"] is not None), "complete previous text block")
            current_block = current_function + "." + match[1]
            need(current_block not in blocks, "unique text block")
            blocks[current_block] = {"function": current_function, "ops": Counter(),
                                     "calls": Counter(), "term": None}
            continue
        need(current_block is not None and blocks[current_block]["term"] is None, "text block body")
        row = blocks[current_block]
        match = re.fullmatch(r"  (?:\w+:\w+|_) = ([a-z][a-z0-9_.]*)\([^)]*\)(?: \{.*\})?", line)
        if match:
            row["ops"][match[1]] += 1
            if match[1] == "call":
                target = re.search(r'\{"function":"(\w+)"\}$', line)
                need(target is not None, "fixed textual direct call")
                row["calls"][target[1]] += 1
            continue
        match = re.fullmatch(r"  ret\(\w+\)", line)
        if match:
            row["term"] = ("ret",)
            continue
        match = re.fullmatch(r"  jump (\w+)\([^)]*\)", line)
        if match:
            row["term"] = ("jump", current_function + "." + match[1])
            continue
        match = re.fullmatch(r"  branch \w+ (\w+)\([^)]*\) (\w+)\([^)]*\)", line)
        need(match is not None, "fixed textual terminator")
        row["term"] = ("branch", current_function + "." + match[1], current_function + "." + match[2])
    need(current_function is None and len(functions) in (6, 8), "complete fixed source partition")
    for name, fn in functions.items():
        need(fn["entry"] in blocks, "declared textual entry")
    for row in blocks.values():
        need(row["term"] is not None and all(target in blocks for target in row["term"][1:])
             and all(target in functions for target in row["calls"]), "closed textual edge/call names")
    structure = {"functions": len(functions), "blocks": len(blocks),
                 "statements": sum(sum(row["ops"].values()) + 1 for row in blocks.values()),
                 "internal_call_sites": sum(sum(row["calls"].values()) for row in blocks.values()),
                 "imports": 0, "operations": sorted({op for row in blocks.values() for op in row["ops"]})}
    return {"functions": functions, "blocks": blocks, "structure": structure}


def positive_counts(value, allowed, label):
    need(type(value) is dict and set(value) <= set(allowed), "receipt " + label + " names")
    need(all(type(count) is int and 0 < count <= 2000000 for count in value.values()),
         "receipt " + label + " positive integer counts")
    return Counter(value)


def nonzero(counter):
    return dict(sorted((key, value) for key, value in counter.items() if value))


def check_receipt_arithmetic(receipt, topology):
    need(set(receipt) == {
        "steps", "step_limit", "maximum_call_depth", "call_depth_limit", "function_entries",
        "block_entries", "operation_counts", "branch_counts", "buffer_byte_reads",
        "buffer_byte_writes", "written_positions", "loans_created", "loans_ended",
        "access_event_sha256"}, "complete unchanged core receipt keys")
    need(receipt["step_limit"] == 2000000 and receipt["call_depth_limit"] == 32
         and receipt["loans_created"] == receipt["loans_ended"] == 0, "original receipt bounds/no loans")
    functions, blocks = topology["functions"], topology["blocks"]
    entries = positive_counts(receipt["function_entries"], functions, "functions")
    visits = positive_counts(receipt["block_entries"], blocks, "blocks")
    ops = positive_counts(receipt["operation_counts"], topology["structure"]["operations"], "operations")
    branch_names = {name + suffix for name, row in blocks.items()
                    if row["term"][0] == "branch" for suffix in (":true", ":false")}
    branches = positive_counts(receipt["branch_counts"], branch_names, "branches")
    need(entries[EXPORT] == 1, "one saved public source entry")
    expected_calls, expected_ops, incoming, returns = Counter({EXPORT: 1}), Counter(), Counter(), Counter()
    for name, count in entries.items():
        incoming[functions[name]["entry"]] += count
    for name, count in visits.items():
        row = blocks[name]
        for op, multiplicity in row["ops"].items():
            expected_ops[op] += count * multiplicity
        for target, multiplicity in row["calls"].items():
            expected_calls[target] += count * multiplicity
        term = row["term"]
        if term[0] == "ret":
            returns[row["function"]] += count
        elif term[0] == "jump":
            incoming[term[1]] += count
        else:
            yes, no = branches[name + ":true"], branches[name + ":false"]
            need(yes + no == count, "branch outcomes sum to observed block visits")
            incoming[term[1]] += yes
            incoming[term[2]] += no
    need(nonzero(expected_calls) == receipt["function_entries"], "text-call weighted entry counts")
    need(nonzero(expected_ops) == receipt["operation_counts"], "text-operation weighted counts")
    need(nonzero(incoming) == receipt["block_entries"], "saved CFG-flow integer conservation")
    need(nonzero(returns) == receipt["function_entries"], "one return per saved function entry")
    need(all(name.rsplit(":", 1)[0] in visits for name in branches), "no branch in unvisited block")
    expected_steps = sum(entries.values()) + 2 * sum(visits.values()) + sum(ops.values())
    need(type(receipt["steps"]) is int and receipt["steps"] == expected_steps <= 2000000,
         "original tick accounting from saved counts")
    need(type(receipt["maximum_call_depth"]) is int
         and 1 <= receipt["maximum_call_depth"] <= min(32, sum(entries.values())),
         "reported peak depth lies within original bounds")
    return expected_steps


def original_guards(number):
    return (bytes((0x41 + number * 17 + i) & 255 for i in range(GUARD)),
            bytes((0xC1 + number * 11 + i) & 255 for i in range(GUARD)))


def hex_bytes(text, maximum, label):
    need(type(text) is str and len(text) <= 2 * maximum and len(text) % 2 == 0,
         label + " finite even hex extent")
    raw = bytes.fromhex(text)
    need(raw.hex() == text, label + " canonical complete lowercase hex")
    return raw


def allocation(row, payload, index, allocation_id):
    prefix, suffix = original_guards(index)
    expected = prefix + payload + suffix
    need(type(row) is dict and set(row) == {"allocation_id", "label", "payload_span",
         "allocation_bytes", "allocation_hex", "payload_hex", "prefix_hex", "suffix_hex"},
         "exact saved allocation fields")
    raw = hex_bytes(row["allocation_hex"], 4096 + 2 * GUARD, "full allocation")
    need(row["allocation_id"] == allocation_id and row["label"] == LABELS[index]
         and row["payload_span"] == [GUARD, GUARD + len(payload)]
         and row["allocation_bytes"] == len(expected) == len(raw), "allocation identity/shape")
    need(raw == expected and row["payload_hex"] == payload.hex()
         and row["prefix_hex"] == prefix.hex() and row["suffix_hex"] == suffix.hex(),
         "complete allocation/payload/two guards")
    return raw


def journal_review(raw, before, after, receipt):
    need(len(raw) % EVENT.size == 0 and len(raw) // EVENT.size <= MAX_EVENTS_PER_CALL,
         "complete bounded six-byte journal")
    current = [bytearray(value) for value in before]
    counts = (Counter(), Counter())
    positions, marked, hasher = {}, [], hashlib.sha256()
    for index, record in enumerate(EVENT.iter_unpack(raw)):
        kind, root, offset, octet, marker = record
        need(kind in (0, 1) and root in (0, 1, 2) and marker in (0, 1)
             and offset < len(current[root]), "journal record domain")
        label = LABELS[root]
        if kind == 0:
            need(current[root][offset] == octet, "saved read equals exact prior byte state")
        else:
            need(root != 0, "saved readonly request never written")
            current[root][offset] = octet
            positions.setdefault(label, set()).add(GUARD + offset)
        counts[kind][label] += 1
        hasher.update(f"{'read' if kind == 0 else 'write'}:{label}:{GUARD + offset}:{octet}\n".encode("ascii"))
        if marker:
            marked.append(index)
    need(tuple(bytes(value) for value in current) == tuple(after), "every byte after complete journal replay")
    need(nonzero(counts[0]) == receipt["buffer_byte_reads"]
         and nonzero(counts[1]) == receipt["buffer_byte_writes"], "original access counters")
    need({label: sorted(value) for label, value in sorted(positions.items())} == receipt["written_positions"],
         "exact written positions from all events")
    need(hasher.hexdigest() == receipt["access_event_sha256"], "original ordered access hash")
    need(sum(counts[0].values()) == receipt["operation_counts"].get("buffer.load", 0)
         and sum(counts[1].values()) == receipt["operation_counts"].get("buffer.store", 0),
         "one observed byte event per original buffer load/store")
    return marked


def normalized_journal(raw, request, expected_extra):
    records = tuple(EVENT.iter_unpack(raw))
    marked = [index for index, row in enumerate(records) if row[4]]
    need(len(marked) == (8 if expected_extra else 0), "only declared eight extra reads")
    if expected_extra:
        first = marked[0]
        need(marked == list(range(first, first + 8)), "eight contiguous marked records")
        need([records[first + i] for i in range(8)] ==
             [(0, 0, i, request[i], 1) for i in range(8)], "marked bytes are exact opcode reread")
        prior = records[:first]
        need(all(row[0] == 0 for row in prior), "reread precedes every write")
        need([row for row in prior if row[:2] == (0, 0)] ==
             [(0, 0, i, request[i], 0) for i in range(8)],
             "exactly original opcode reads precede additional reads")
    return b"".join(raw[index * EVENT.size:(index + 1) * EVENT.size]
                    for index, row in enumerate(records) if not row[4])


def alias_row(row, index):
    variant = VARIANTS[index // 3]
    pair = ((0, 1), (0, 2), (1, 2))[index % 3]
    need(row["kind"] == "caller_contract_refusal" and row["variant"] == variant
         and row["pair"] == list(pair) and row["status"] == "PRE_ENTRY_CONTRACT_REFUSAL"
         and type(row["reason"]) is str and "mutable view alias" in row["reason"],
         "ordered saved pre-entry alias refusal")
    shared = bytes((i * 19 + 0x35) & 255 for i in range(768))
    separate = bytes((i * 23 + 0x73) & 255 for i in range(768))
    views = [{"root": LABELS[i], "allocation": "shared" if i in pair else "separate",
              "span": ((32, 96), (48, 80), (64, 608))[i], "mutable": i > 0} for i in range(3)]
    for value in views:
        value["span"] = list(value["span"])
    need(row["views"] == views and row["allocations_before_hex"] ==
         row["allocations_after_hex"] == [shared.hex(), separate.hex()],
         "all saved alias bytes and exact view geometry")
    receipt = row["source_model"]
    need(receipt["step_limit"] == 2000000 and receipt["call_depth_limit"] == 32
         and receipt["steps"] == receipt["maximum_call_depth"] ==
         receipt["loans_created"] == receipt["loans_ended"] == 0,
         "alias bounds and zero entry/step/depth/loan")
    for name in ("function_entries", "block_entries", "operation_counts", "branch_counts",
                 "buffer_byte_reads", "buffer_byte_writes", "written_positions"):
        need(receipt[name] == {}, "alias no saved count/effect")
    need(receipt["access_event_sha256"] == hashlib.sha256(b"").hexdigest(),
         "alias empty ordered access stream")
    return variant, pair


def review_trace(path, expected, namespace, topologies):
    ordinary = aliases = total_bytes = allocation_bytes = extra_reads = 0
    raw_hash = hashlib.sha256()
    persistent = {}
    statuses = {name: Counter() for name in VARIANTS}
    phases, steps = Counter(), Counter()
    peaks = {name: 0 for name in VARIANTS}
    depths = {name: 0 for name in VARIANTS}
    event_totals = {name: Counter() for name in VARIANTS}
    with gzip.open(path, "rb") as stream:
        while True:
            raw = stream.readline(8 * 1024 * 1024 + 1)
            if not raw:
                break
            need(len(raw) <= 8 * 1024 * 1024 and raw.endswith(b"\n") and raw.strip(),
                 "complete finite trace row")
            total_bytes += len(raw)
            need(total_bytes <= MAX_RAW_TRACE_BYTES, "original raw trace bound")
            raw_hash.update(raw)
            row = exact_json(raw)
            if row["kind"] == "caller_contract_refusal":
                need(ordinary == len(expected.cases) and aliases < 6, "six alias rows follow all ordinary cases")
                alias_row(row, aliases)
                aliases += 1
                continue
            need(row["kind"] == "ordinary_differential" and aliases == 0
                 and ordinary < len(expected.cases), "ordered finite ordinary data rows")
            case = expected.cases[ordinary]
            need(row["index"] == ordinary + 1 and row["name"] == case["name"]
                 and row["phase"] == case["phase"] and row["lifetime"] == case["lifetime"]
                 and row["status"] == "PASS", "case identity/order/status")
            need(row["before_payloads"] == [value.hex() for value in case["roots"]]
                 and row["expected_status"] == case["expected_status"]
                 and row["expected_after_payloads"] ==
                 [value.hex() for value in case["expected_roots"]], "complete independently expected roots")
            need(namespace["map_model"](*case["roots"]) ==
                 (case["expected_status"], case["expected_roots"][1], case["expected_roots"][2]),
                 "pure mathematical expectation remains exact")
            need(set(row["variants"]) == set(VARIANTS), "two fixed saved variants")
            journals = {}
            for variant in VARIANTS:
                observed = row["variants"][variant]
                need(observed["export_call_started"] is True and observed["export_call_returned"] is True
                     and type(observed["status"]) is int
                     and observed["status"] == case["expected_status"]
                     and observed["allocation_disjointness"] == "three distinct bytearray objects",
                     "saved call attribution and declared root relation")
                need(len(observed["allocations_before"]) == len(observed["allocations_after"]) == 3,
                     "all three saved roots")
                for index in range(3):
                    aid = (variant + ":" + case["lifetime"] + ":persistent-state"
                           if index == 2 and case["lifetime"] is not None
                           else variant + ":" + case["name"] + ":" + LABELS[index])
                    before = allocation(observed["allocations_before"][index], case["roots"][index], index, aid)
                    after = allocation(observed["allocations_after"][index], case["expected_roots"][index], index, aid)
                    allocation_bytes += len(before)
                    if index == 0:
                        need(before == after, "entire saved readonly allocation preserved")
                    if index == 2 and case["lifetime"] is not None:
                        if aid in persistent:
                            need(persistent[aid] == before, "complete saved persistent-state continuity")
                        persistent[aid] = after
                journal = hex_bytes(observed["access_events_hex"],
                                    MAX_EVENTS_PER_CALL * EVENT.size, "full journal")
                need(identity(journal) == observed["access_events"], "original journal whole-byte identity")
                receipt = observed["source_model"]
                check_receipt_arithmetic(receipt, topologies[variant])
                journal_review(journal, case["roots"], case["expected_roots"], receipt)
                journals[variant] = journal
                statuses[variant][str(observed["status"])] += 1
                steps[variant] += receipt["steps"]
                peaks[variant] = max(peaks[variant], receipt["steps"])
                depths[variant] = max(depths[variant], receipt["maximum_call_depth"])
                event_totals[variant]["reads"] += sum(receipt["buffer_byte_reads"].values())
                event_totals[variant]["writes"] += sum(receipt["buffer_byte_writes"].values())
            request, reply, state = case["roots"]
            valid = len(reply) == 32 and len(request) >= 8 and namespace["decode_book"](state) is not None
            extra = valid and struct.unpack_from("<Q", request)[0] != 0
            need(normalized_journal(journals["original"], request, False) == journals["original"],
                 "original has no marked extra event")
            normalized = normalized_journal(journals["outlined"], request, extra)
            need(normalized == journals["original"]
                 and identity(normalized) == row["normalized_event_identity"]
                 and row["extra_request_reads"] == 8 * int(extra),
                 "full ordered differential event equality after exact declared deletion")
            old_calls = row["variants"]["original"]["source_model"]["function_entries"]
            new_calls = dict(row["variants"]["outlined"]["source_model"]["function_entries"])
            need(new_calls.pop("anon_map_transition", 0) == int(extra)
                 and new_calls.pop("anon_map_query", 0) == int(valid and not extra),
                 "two declared outline helper multiplicities")
            if extra:
                need(new_calls.get("read_req", 0) >= 1, "declared additional read helper")
                new_calls["read_req"] -= 1
                if new_calls["read_req"] == 0:
                    del new_calls["read_req"]
            need(new_calls == old_calls, "all remaining original helper entry counts")
            ordinary += 1
            phases[case["phase"]] += 1
            extra_reads += 8 * int(extra)
    need(ordinary == len(expected.cases) and aliases == 6 and len(persistent) == 12,
         "whole finite trace completed, two variants of six persistent histories")
    replay = {"ordinary_differential_cases": ordinary, "contract_refusals": aliases,
              "source_entries_and_returns": 2 * ordinary,
              "extra_request_octet_reads": extra_reads,
              "uncompressed_bytes": total_bytes, "uncompressed_sha256": raw_hash.hexdigest(),
              "status_counts": {name: nonzero(value) for name, value in statuses.items()},
              "phase_counts": nonzero(phases), "total_source_steps": dict(steps),
              "maximum_case_steps": peaks, "maximum_case_depth": depths,
              "persistent_state_allocations": 12, "additional_HIA_calls_during_readback": 0}
    counters = {
        "original_export_attempts": ordinary, "original_export_returns": ordinary,
        "outlined_export_attempts": ordinary, "outlined_export_returns": ordinary,
        "complete_allocation_bytes_compared": allocation_bytes,
        "completed_differential_cases": ordinary, "extra_request_octet_reads": extra_reads,
        "contract_attempts": 6, "contract_refusals": 6}
    return replay, counters, {name: dict(value) for name, value in event_totals.items()}


def verify_log_transport(raw_log, files):
    headers, pieces = {}, {}
    file_marker = "HEPTAKERNEL_ANON_MODEL_FILE_V1 "
    part_marker = "HEPTAKERNEL_ANON_MODEL_PART_V1 "
    for line in raw_log.decode("utf-8").splitlines():
        if file_marker in line:
            row = exact_json(line.split(file_marker, 1)[1])
            name = row["name"]
            need(name in files and name not in headers and row["encoding"] == "base64"
                 and row["part_chars"] == 4096 and type(row["parts"]) is int and row["parts"] >= 0,
                 "unique exact original FILE marker")
            need(without_mode(row) == files[name]["identity"], "log header binds complete original file")
            headers[name] = row
            pieces[name] = {}
        elif part_marker in line:
            row = exact_json(line.split(part_marker, 1)[1])
            name, index = row["name"], row["index"]
            need(name in headers and type(index) is int and 0 <= index < headers[name]["parts"]
                 and row["parts"] == headers[name]["parts"] and index not in pieces[name]
                 and type(row["base64"]) is str and len(row["base64"]) <= 4096,
                 "unique bounded original PART marker")
            pieces[name][index] = row["base64"]
    need(set(headers) == set(files), "all three original log transport files")
    result = {}
    for name, header in headers.items():
        count = header["parts"]
        need(set(pieces[name]) == set(range(count)), "complete original log part sequence")
        encoded_parts = [pieces[name][index] for index in range(count)]
        need(all(len(value) == 4096 for value in encoded_parts[:-1]), "complete nonfinal log chunks")
        encoded_raw = "".join(encoded_parts)
        need(len(encoded_raw) == 4 * ((header["bytes"] + 2) // 3)
             and count == (len(encoded_raw) + 4095) // 4096, "exact base64 extent/part count")
        restored = base64.b64decode(encoded_raw, validate=True)
        need(base64.b64encode(restored).decode("ascii") == encoded_raw
             and identity(restored) == files[name]["identity"], "canonical base64 and whole restored identity")
        position = 0
        with files[name]["path"].open("rb") as stream:
            while True:
                block = stream.read(1024 * 1024)
                if not block:
                    break
                need(block == restored[position:position + len(block)], "whole log/file bytes")
                position += len(block)
        need(position == len(restored), "complete original log/file byte equality")
        result[name] = {"identity": identity(restored), "parts": count,
                        "all_raw_bytes_equal_saved_file": True}
    return result


def verify_archive(archive_path, manifest_raw, run_root, initial_inventory):
    manifest = exact_json(manifest_raw)
    need(manifest["schema"] == "heptakernel.anon-map-outlined-model-ci-archive.v1"
         and manifest["all_regular_members_whole_byte_readback"] is True
         and manifest["archive"] == file_identity(archive_path), "original archive/manifest identity")
    need(manifest["members"] == initial_inventory and len(initial_inventory) == 47,
         "all original CI/model/source files exactly fill 47-member archive")
    seen = {}
    with gzip.open(archive_path, "rb") as uncompressed:
        with tarfile.open(fileobj=uncompressed, mode="r|") as tar:
            for member in tar:
                name = member.name
                need(member.isfile() and name in initial_inventory and name not in seen,
                     "only exact unique regular original archive members")
                row = initial_inventory[name]
                need(member.size == row["bytes"] and member.mode == row["mode"]
                     and member.mtime == 0 and member.uid == member.gid == 0
                     and member.uname == member.gname == "", "original archive member extent/mode/header")
                saved_path = safe_path(run_root, name)
                source = tar.extractfile(member)
                need(source is not None, "regular member data stream")
                digest, git = hashlib.sha256(), hashlib.sha1(
                    b"blob " + str(member.size).encode("ascii") + b"\0")
                count = 0
                with saved_path.open("rb") as saved:
                    while True:
                        block = source.read(1024 * 1024)
                        if not block:
                            break
                        need(saved.read(len(block)) == block, "every original tar/saved-file byte")
                        count += len(block)
                        digest.update(block)
                        git.update(block)
                    need(saved.read(1) == b"", "no extra saved member bytes")
                observed = {"bytes": count, "sha256": digest.hexdigest(),
                            "git_blob": git.hexdigest(), "mode": member.mode}
                need(observed == row, "whole original archive member identity")
                seen[name] = observed
        # Drain the gzip reader to its CRC/ISIZE check; nothing is extracted.
        while uncompressed.read(1024 * 1024):
            pass
    need(seen == initial_inventory, "complete original archive member set")
    return {"regular_files": len(seen), "member_bytes": sum(row["bytes"] for row in seen.values()),
            "all_member_bytes_and_modes_compared": True, "gzip_read_to_checked_EOF": True,
            "archive": manifest["archive"]}


def check_completed_provenance(run_raw, job_raw, ci):
    run, observation = exact_json(run_raw), exact_json(job_raw)
    need(run["id"] == RUN_ID and run["head_sha"] == SOURCE_COMMIT
         and run["head_branch"] == BRANCH and run["status"] == "completed"
         and run["conclusion"] == "success" and run["run_attempt"] == 1
         and run["path"] == WORKFLOW, "actual original run successful at fixed source")
    need(observation["schema"] == "heptakernel.github-structured-job-observation.v1"
         and observation["repository"] == REPOSITORY and observation["requested_run_id"] == RUN_ID,
         "fixed structured-job observation attribution")
    job = observation["job"]
    need(job["id"] == JOB_ID and job["run_id"] == RUN_ID and job["status"] == "completed"
         and job["conclusion"] == "success" and job["steps"]
         and all(step["status"] == "completed" and step["conclusion"] in ("success", "skipped")
                 for step in job["steps"]), "actual job completion, not an embedded PASS alone")
    need(ci["schema"] == "heptakernel.anon-map-outlined-source-model-ci.v1"
         and ci["status"] == "PASS" and ci["repository"] == REPOSITORY
         and ci["source_commit"] == SOURCE_COMMIT
         and ci["source_ref"] == "refs/heads/" + BRANCH
         and ci["model_driver_process_starts"] == 1
         and ci["driver_Python_AST_parsed"] is True
         and ci["all_source_and_model_artifact_bytes_reread"] is True
         and ci["original_streams_reread"] is True, "original complete CI receipt")
    for key in ("author_process_starts", "compiler_processes", "linker_processes",
                "native_subject_entries", "provider_entries", "library_loads", "guest_entries"):
        need(ci[key] == 0, "original CI scope")
    need(ci["runtime_activation"] is False and ci["full_linux_acceptance"] == "HOLD"
         and ci["new_HIA_interpreter_or_validator"] is False, "original CI qualification boundary")
    return {"run_id": RUN_ID, "job_id": JOB_ID, "source_commit": SOURCE_COMMIT,
            "run_conclusion": "success", "job_conclusion": "success",
            "returned_steps": len(job["steps"]), "original_model_driver_process_starts": 1,
            "external_service_provenance_independently_attested_online": False,
            "boundary": "Pinned original API/log bytes are supplied by a separately reviewed GitHub retrieval; this reviewer makes no network call."}


def check_model_report(model, ci, source_ids, source_model_topology):
    need(model["schema"] == "heptakernel.anon-map-outlined-source-model.v1"
         and model["status"] == "SOURCE_MODEL_DIFFERENTIAL_PASS",
         "complete original model result")
    count = model["completed_differential_cases"]
    need(type(count) is int and 0 < count <= MAX_CASES
         and model["source_model_export_entries"] == model["source_model_export_returns"] == 2 * count
         and model["pre_entry_alias_attempts"] == model["pre_entry_alias_refusals"] == 6,
         "original source-entry/return/alias separation")
    need(model["all_inputs_and_complete_artifacts_reread"] is True
         and model["full_expected_actual_buffers_and_guards_saved"] is True
         and model["full_ordered_access_journals_saved"] is True
         and model["native_or_full_runtime_qualified"] is False
         and model["stack_budget_qualified"] is False
         and model["remaining_component_policy_bytes"] == 76480
         and model["component_reservation_bytes"] == 65536, "original retained qualification boundaries")
    expected_executions = {"author_processes", "native_compilers", "linkers",
                           "native_subject_entries", "native_library_loads",
                           "providers", "guests", "privileged_operations"}
    need(set(model["executions"]) == expected_executions
         and all(value == 0 for value in model["executions"].values()), "all original excluded operations")
    loads = model["verified_python_loads"]
    need(loads == {
        "model_core": source_ids[CORE],
        "fixture_selected_from_complete_raw": source_ids[FIXTURE],
        "model_loaded_from_same_verified_bytes": True,
        "core_primitives_or_validator_changed": False, "source_model_controls_rerun": False,
        "new_interpreter_implemented": False}, "original unchanged model/source identity")
    need(model["source_structure"] ==
         {name: topology["structure"] for name, topology in source_model_topology.items()},
         "original structure counts match independent source-text counting")
    need(ci["completed_differential_cases"] == count and ci["source_model_entries"] ==
         ci["source_model_returns"] == 2 * count and ci["pre_entry_contract_refusals"] == 6,
         "parent and child count attribution")
    return count


def check_child_streams(stdout_raw, stderr_raw, ci, model, model_id):
    need(ci["stdout"] == identity(stdout_raw) and ci["stderr"] == identity(stderr_raw)
         and stderr_raw == b"", "complete original child streams")
    command = ci["command"]
    root = model["source_root"]
    need(type(root) is str and Path(root).is_absolute(), "original declared source root")
    expected_argv = [
        model["host_python"]["executable"], "-I", "-S", "-B", root + "/" + DRIVER,
        "--root", root, "--output", root + "/build/anon-map-outlined-source-model-ci/run/model"]
    need(command["argv"] == expected_argv and command["cwd"] == root
         and command["environment"] == {"PATH": "", "LC_ALL": "C", "PYTHONHASHSEED": "0"}
         and command["timeout_seconds"] == 2400 and command["exit_code"] == 0,
         "exact original single-model-driver command")
    need(type(command["elapsed_seconds"]) in (int, float)
         and 0 <= command["elapsed_seconds"] < float("inf"), "finite original recorded elapsed time")
    need(stdout_raw.endswith(b"\n"), "complete original stdout line ending")
    rows = [exact_json(line) for line in stdout_raw.splitlines()]
    count = model["completed_differential_cases"]
    progress = list(range(25, count + 1, 25))
    if count % 25:
        progress.append(count)
    expected = [{"event": "SOURCE_MODEL_PROGRESS", "completed_differential_cases": value,
                 "original_returns": value, "outlined_returns": value,
                 "planned_differential_cases": count} for value in progress]
    expected.append({"status": model["status"], "cases": count, "source_entries": 2 * count,
                     "alias_refusals": 6, "report": model_id})
    need(rows == expected, "every original stdout progress row and final raw-report identity")
    return {"original_command": command, "progress_rows": len(progress),
            "all_progress_rows_consistent_with_complete_saved_trace": True,
            "stdout": identity(stdout_raw), "stderr": identity(stderr_raw)}


def actual_paths(run_root, provenance_root):
    return {
        "ci_report": run_root / "report.json",
        "model_report": run_root / "model" / "report.json",
        "trace": run_root / "model" / "cases.jsonl.gz",
        "driver_stdout": run_root / "driver.stdout",
        "driver_stderr": run_root / "driver.stderr",
        "fixture_inventory": run_root / "model" / "fixture-inventory.json",
        "fixture_selection": run_root / "model" / "fixture-selection.json",
        "run_api": provenance_root / "run-api.json",
        "job_observation": provenance_root / "job-observation.json",
        "job_log": provenance_root / "job.log",
        "archive_manifest": provenance_root / "archive-manifest.json",
        "archive": provenance_root / "evidence.tar.gz",
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run-root", type=Path, required=True,
                        help="read-only extracted original run tree, not a checkout or new campaign")
    parser.add_argument("--provenance-root", type=Path, required=True,
                        help="read-only original log/API/archive/manifest bytes")
    parser.add_argument("--output", type=Path, required=True, help="fresh independent data-review directory")
    args = parser.parse_args()
    output, owned_output = args.output.resolve(), False
    report = {"schema": "heptakernel.anon-map-outlined-saved-model-data-review.v1",
              "status": "STARTING", "source_commit": SOURCE_COMMIT,
              "review_execution": {"original_HIA_parser_calls": 0, "HIA_model_calls": 0,
                                  "original_driver_calls": 0, "compiler_calls": 0, "linker_calls": 0,
                                  "subject_entries": 0, "provider_entries": 0, "library_loads": 0,
                                  "guest_entries": 0, "subprocesses": 0, "workflow_triggers": 0}}
    try:
        # This is deliberately the first qualification gate. In this draft it
        # refuses before evidence reads, AST compilation or math enumeration.
        need(type(ACTUAL_PINS) is dict and set(ACTUAL_PINS) == set(ACTUAL_ROLES),
             "SOURCE_DRAFT: exact completed original report/trace/CI pins are not populated")
        for role, pin in ACTUAL_PINS.items():
            need(type(pin) is dict and set(pin) == {"bytes", "sha256", "git_blob"}
                 and type(pin["bytes"]) is int and pin["bytes"] >= 0
                 and re.fullmatch(r"[0-9a-f]{64}", pin["sha256"])
                 and re.fullmatch(r"[0-9a-f]{40}", pin["git_blob"]), "exact actual pin: " + role)
        need(sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode
             and not sys.flags.optimize and __debug__ and sys.version_info[:2] == (3, 12),
             "review under Python -I -S -B, fixed Python3.12 arithmetic/RNG family")
        run_root, provenance_root = args.run_root.resolve(), args.provenance_root.resolve()
        need(run_root.is_dir() and provenance_root.is_dir()
             and not output.exists() and not output.is_relative_to(run_root)
             and not output.is_relative_to(provenance_root), "distinct existing inputs/fresh review output")
        own_raw = read_bytes(Path(__file__).resolve())
        paths = actual_paths(run_root, provenance_root)
        for role, path in paths.items():
            need(file_identity(path) == ACTUAL_PINS[role], "pinned original actual file: " + role)
        initial_inventory = inventory(run_root)
        original = {role: read_bytes(path, ACTUAL_PINS[role])
                    for role, path in paths.items() if role not in ("trace", "archive")}
        ci, model = exact_json(original["ci_report"]), exact_json(original["model_report"])
        provenance = check_completed_provenance(original["run_api"], original["job_observation"], ci)
        need(ci["model_report"] == identity(original["model_report"]), "parent binds original model report bytes")
        saved, source_ids, model_sources = bind_saved_sources(run_root, ci, model)
        topology = {name: text_topology(saved[path])
                    for name, path in (("original", OLD_SOURCE), ("outlined", NEW_SOURCE))}
        count = check_model_report(model, ci, source_ids, topology)
        actual_model_files = {name[len("model/"):]: without_mode(row)
                              for name, row in initial_inventory.items()
                              if name.startswith("model/") and name != "model/report.json"}
        expected_model_names = {"inputs/" + name for name in (*model_sources, DRIVER)}
        expected_model_names.update({"fixture-selection.json", "fixture-inventory.json", "cases.jsonl.gz"})
        need(set(actual_model_files) == expected_model_names and len(actual_model_files) == 22
             and model["artifact_count"] == 22
             and model["artifact_inventory"] == actual_model_files, "all twenty-two original model artifacts")
        expected_run_names = {"inputs/" + name for name in source_ids}
        expected_run_names.update("model/" + name for name in expected_model_names)
        expected_run_names.update({"model/report.json", "report.json", "driver.stdout", "driver.stderr"})
        need(set(initial_inventory) == expected_run_names and len(initial_inventory) == 47,
             "complete forty-seven original regular run files")
        need(ci["artifacts_excluding_ci_report"] ==
             {name: row for name, row in initial_inventory.items() if name != "report.json"},
             "all original parent artifact identities and modes")
        archive = verify_archive(paths["archive"], original["archive_manifest"], run_root, initial_inventory)
        exported = verify_log_transport(original["job_log"], {
            "evidence.tar.gz": {"path": paths["archive"], "identity": ACTUAL_PINS["archive"]},
            "archive-manifest.json": {"path": paths["archive_manifest"],
                                      "identity": ACTUAL_PINS["archive_manifest"]},
            "run/report.json": {"path": paths["ci_report"], "identity": ACTUAL_PINS["ci_report"]}})
        namespace, selected, enumerators = arithmetic_namespace(saved)
        selection = {
            "source": source_ids[FIXTURE], "constants": list(CONSTANTS), "functions": list(PURE_FUNCTIONS),
            "selected_nodes": selected, "whole_fixture_module_imported": False,
            "native_Campaign_selected": False, "original_build_helper_imported": False}
        need(exact_json(original["fixture_selection"]) == selection, "exact original pure arithmetic node selection")
        expected, plan = expected_inventory(namespace)
        need(exact_json(original["fixture_inventory"]) == plan and len(expected.cases) == count
             and model["histories"] == expected.histories and model["ordinary_history_count"] == 6,
             "complete independent arithmetic fixture inventory and history expectations")
        replay, counters, event_totals = review_trace(paths["trace"], expected, namespace, topology)
        need(replay == model["saved_trace_readback"] and counters == model["counter_totals"],
             "all reconstructed aggregate counts equal unchanged original model report")
        streams = check_child_streams(original["driver_stdout"], original["driver_stderr"], ci, model,
                                      identity(original["model_report"]))
        need(inventory(run_root) == initial_inventory, "complete final original-run inventory reread")
        for role, path in paths.items():
            need(file_identity(path) == ACTUAL_PINS[role], "final original actual-file identity reread: " + role)
        for name, raw in saved.items():
            need(read_bytes(safe_path(run_root / "inputs", name)) == raw,
                 "final whole original source byte reread")
        need(read_bytes(Path(__file__).resolve()) == own_raw, "reviewer source final whole-byte reread")
        report.update({
            "status": "SAVED_MODEL_DATA_REVIEW_PASS", "blocking_findings": [],
            "original_CI_report": identity(original["ci_report"]),
            "original_model_report": identity(original["model_report"]),
            "original_actual_file_pins": ACTUAL_PINS,
            "source_input_count": 21, "model_artifact_count": 22,
            "regular_original_run_files": 47, "original_run_inventory": initial_inventory,
            "source_inputs": source_ids, "reviewer_source": identity(own_raw),
            "original_CI_provenance": provenance, "original_command_streams": streams,
            "archive_review": archive, "original_log_export_review": exported,
            "independent_arithmetic_fixture_nodes": selection,
            "independent_pure_enumerator_nodes": enumerators,
            "whole_fixture_module_imported": False, "whole_driver_module_imported": False,
            "original_core_imported_or_executed": False,
            "independent_saved_trace_reconstruction": replay,
            "independent_saved_counter_totals": counters,
            "independent_journal_byte_event_totals": event_totals,
            "full_original_roots_and_guards_verified": True,
            "full_original_event_order_verified_after_only_declared_eight_byte_reread": True,
            "function_block_operation_flow_integer_consistency_verified": True,
            "whole_original_trace_gzip_read_to_CRC_EOF": True,
            "full_original_inputs_and_artifacts_reread": True,
            "original_JSON_or_u64_report_bytes_rewritten": False,
            "source_only_arithmetic_fixture_generation_is_not_a_subject_campaign": True,
            "limitations": [
                "This rereads saved original observations. It supplies no new HIA source-model or native execution.",
                "Only pinned pure mathematical fixture/enumerator nodes execute; original Machine, parser and driver never load.",
                "Textual CFG/count conservation is a bookkeeping check, not evaluation of HIA branch values or instructions.",
                "Complete saved allocation bytes and identifiers establish transcript continuity, not independent proof of Python object identity or physical aliasing.",
                "Peak source depth is checked against original bounds and aggregated; its dynamic call ordering is not reconstructed.",
                "GitHub retrieval is the external provenance source; this offline reviewer cannot attest the service independently.",
                "No provider, physical owner, page table, runtime activation or full Linux acceptance is established."
            ],
            "native_or_runtime_qualification_added": False,
            "stack_budget_qualification_added": False,
            "full_linux_acceptance": "HOLD"})
        output.mkdir(parents=True)
        owned_output = True
        review_raw = encoded(report)
        write_checked(output / "review.json", review_raw)
        need((output / "review.json").read_bytes() == review_raw, "final new receipt exact bytes")
        print(json.dumps({"status": report["status"], "original_cases": count,
                          "new_HIA_calls": 0, "review": identity(review_raw)}, sort_keys=True), flush=True)
        return 0
    except BaseException as error:
        cleanup_errors = []
        if owned_output:
            try:
                (output / "review.json").unlink(missing_ok=True)
            except BaseException as cleanup:
                cleanup_errors.append({"stage": "remove_unverified_review",
                                       "type": type(cleanup).__name__, "message": str(cleanup)})
        failed = {"schema": "heptakernel.anon-map-outlined-saved-model-data-review.v1",
                  "status": "FAILED", "error": {"type": type(error).__name__, "message": str(error)},
                  "cleanup_errors": cleanup_errors,
                  "original_inputs_modified": False, "HIA_model_calls": 0,
                  "native_subject_entries": 0, "compiler_calls": 0, "linker_calls": 0}
        if owned_output:
            try:
                write_checked(output / "failure.json", encoded(failed))
            except BaseException as writing:
                cleanup_errors.append({"stage": "failure_receipt",
                                       "type": type(writing).__name__, "message": str(writing)})
        print(json.dumps(failed, sort_keys=True), file=sys.stderr, flush=True)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
