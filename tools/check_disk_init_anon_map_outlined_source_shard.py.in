#!/usr/bin/env python3
"""One fixed lifetime-preserving shard of the frozen anon-map source model.

Only the unchanged 17640 Python source model is loaded.  Old native Campaign,
build helper, compiler, linker, libraries, providers and guests are not run.
The complete original fixture inventory is generated before selecting one of
three fixed partitions.  A persistent history is never split between shards.
A shard PASS is not a complete-campaign or combined-union PASS.
The original native fixture module is parsed as data; only its pinned pure
constants and selected pure function AST nodes are compiled as Python.
"""
from __future__ import annotations
import argparse
import ast
import builtins
from collections import Counter
import gzip
import hashlib
import json
from pathlib import Path
import random
import struct
import sys
import types

ROOT = Path(__file__).resolve().parents[1]
EXPORT = "native_disk_init_anon_map"
SELF_PATH = "tools/check_disk_init_anon_map_outlined_source_shard.py"
ORIGINAL_DRIVER_PATH = "tools/check_disk_init_anon_map_outlined_source.py"
ORIGINAL_DRIVER_ID = {
    "bytes": 56419,
    "sha256": "cd43315cabd2dca41802a79f97b0a62e2fc4118da8bd03c0e1923dc7f941f497",
    "git_blob": "ba2b3d4e1ed5826b21d52344b65d5ef21869cd78",
}
ORIGINAL_FULL_INVENTORY_ID = {
    "bytes": 3288110,
    "sha256": "4d49df1f5c4f8fd5bab28a2cad1dc31b7ebe0b849d3fbbc5f65f05dee328b11e",
    "git_blob": "6979f7da4f67684b2eec7581e171c96e11fc4ee9",
}
SHARD_COUNT = 3
SHARD_CASE_COUNTS = (398, 393, 399)
MANIFEST_PATH = "validation/anon-map-outlined-source-8180/delivery-manifest.json"
MANIFEST_ID = {
    "bytes": 7619,
    "sha256": "5c26c502230db573a57a88f5368c01e46c95263d6dd69b7d17624911fc3ef899",
    "git_blob": "3a54f390eb1584719c3e176a8d01554921c2d7e6",
}
PREFIX = "validation/anon-map-outlined-source-8180/inputs/"
OLD_PATH = PREFIX + "src/disk_init_anon_map.hepta"
NEW_PATH = "src/disk_init_anon_map_outlined.hepta"
CORE_PATH = PREFIX + "tools/check_mm_policy_source_model.py"
FIXTURE_PATH = PREFIX + "tests/test_disk_init_anon_model.py"
ABI_PATH = PREFIX + "compatibility/disk-init-anon-model-abi.json"
CORE_GIT = "17640f77dd5ccaeb1a67042ca2006145cf1b286d"
OLD_GIT = "0d384efbc7d92e1ff6ffbcada1fb5be83343c2ce"
NEW_GIT = "e2cf73ce9483e83217d7f3c8ba77aae2612fb275"
FIXTURE_GIT = "8fb9d238776a1fb41c13445e990dffea1c3335b6"
CONSTANTS = ("U64", "PAGE", "VA", "WINDOW", "LOW", "HIGH", "MAGIC", "NX", "SEED",
             "MAP_PHASE", "PROTECT_PHASE", "MAP_BITS", "PROTECT_BITS")
FUNCTIONS = ("words", "word", "book", "decode_book", "admit", "transition",
             "map_model", "pattern", "admission_cases")
LABELS = ("request", "reply", "state")
GUARD_BYTES = 32
EVENT = struct.Struct("<BBHBB")  # kind, root index, relative position, octet, outline-reread marker
MAX_CASES = 3000
MAX_EVENTS_PER_CALL = 250000
MAX_RAW_TRACE_BYTES = 1024 * 1024 * 1024


def require(condition, message):
    if not condition:
        raise ValueError(message)


def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest()}


def json_bytes(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")


def exact_json(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            require(key not in result, "duplicate JSON key: " + key)
            result[key] = value
        return result
    return json.loads(raw, object_pairs_hook=pairs,
                      parse_constant=lambda value: (_ for _ in ()).throw(ValueError("nonfinite JSON")))


def write_checked(path, raw):
    require(not path.exists(), "fresh output file required: " + str(path))
    path.parent.mkdir(parents=True, exist_ok=True)
    created = False
    try:
        with path.open("xb") as stream:
            created = True
            require(stream.write(raw) == len(raw), "complete fresh output write")
        require(path.read_bytes() == raw, "output readback: " + str(path))
    except BaseException:
        if created:
            path.unlink(missing_ok=True)
        raise


def read_inputs(root):
    root = root.resolve()
    manifest_raw = (root / MANIFEST_PATH).read_bytes()
    require(identity(manifest_raw) == MANIFEST_ID, "fixed source-delivery manifest")
    manifest = exact_json(manifest_raw)
    require(manifest["schema"] == "heptakernel.anon-map-outlined-source-delivery.v1" and
            manifest["status"] == "SOURCE_ONLY_REMOTE_BYTES_FROZEN" and
            manifest["file_count"] == 17 and manifest["total_bytes"] == 469192,
            "source package identity and count")
    saved = {MANIFEST_PATH: manifest_raw}
    for row in manifest["files"]:
        path = row["path"]
        require(type(path) is str and not Path(path).is_absolute() and ".." not in Path(path).parts
                and path not in saved, "fixed relative input path")
        full = (root / path).resolve()
        require(full.is_relative_to(root), "input escapes checkout")
        raw = full.read_bytes()
        require(identity(raw) == {key: row[key] for key in ("bytes", "sha256", "git_blob")},
                "input identity: " + path)
        saved[path] = raw
    require(len(saved) == 18 and sum(len(raw) for name, raw in saved.items() if name != MANIFEST_PATH) == 469192,
            "complete input inventory")
    for path, sha in ((CORE_PATH, CORE_GIT), (OLD_PATH, OLD_GIT), (NEW_PATH, NEW_GIT),
                      (FIXTURE_PATH, FIXTURE_GIT)):
        require(identity(saved[path])["git_blob"] == sha, "fixed model/source role")
    abi = exact_json(saved[ABI_PATH])
    require(abi["caller_preconditions"][0] ==
            "Stable resident request/reply/state roots with every mutable root physically disjoint from the others.",
            "unchanged root contract")
    return saved


def load_core(raw, origin):
    require(identity(raw)["git_blob"] == CORE_GIT, "exact unchanged core bytes")
    name = "_heptakernel_frozen_17640_anon_outline"
    require(name not in sys.modules, "core module name already used")
    module = types.ModuleType(name)
    module.__file__ = str(origin)
    sys.modules[name] = module
    try:
        exec(compile(raw, str(origin), "exec", dont_inherit=True, optimize=0), module.__dict__)
    except BaseException:
        del sys.modules[name]
        raise
    require(module.MAX_STEPS == 2000000 and module.MAX_DEPTH == 32, "original model bounds")
    return module


def load_pure_fixture(raw, origin):
    require(identity(raw)["git_blob"] == FIXTURE_GIT, "exact original fixture")
    text = raw.decode("ascii")
    tree = ast.parse(text, filename=str(origin))
    selected, inventory = [], []
    got_constants, got_functions = set(), set()
    lines = raw.splitlines(keepends=True)
    for node in tree.body:
        keep = False
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            name = node.targets[0].id
            if name in CONSTANTS:
                require(name not in got_constants, "duplicate selected fixture constant")
                got_constants.add(name)
                keep = True
        elif isinstance(node, ast.FunctionDef) and node.name in FUNCTIONS:
            name = node.name
            require(name not in got_functions and not node.decorator_list, "pure fixture function")
            got_functions.add(name)
            keep = True
        if keep:
            selected.append(node)
            segment = b"".join(lines[node.lineno - 1:node.end_lineno])
            inventory.append({"name": name, "kind": type(node).__name__,
                              "first_line": node.lineno, "last_line": node.end_lineno,
                              "source_segment": identity(segment)})
    require(got_constants == set(CONSTANTS) and got_functions == set(FUNCTIONS),
            "exact pure fixture selection")
    require(all(not isinstance(node, (ast.Import, ast.ImportFrom, ast.ClassDef))
                for node in selected), "no native module imports or classes selected")
    # The fixed selected code only needs these builtins plus struct.  In
    # particular __import__, eval, exec, open and native loaders are absent.
    safe_names = ("int", "bytes", "bytearray", "list", "tuple", "set", "dict", "range",
                  "len", "any", "all", "next", "min", "max", "enumerate", "zip",
                  "AssertionError")
    namespace = {"__builtins__": {name: getattr(builtins, name) for name in safe_names},
                 "__name__": "_frozen_anon_pure_fixture", "struct": struct}
    selected_tree = ast.Module(body=selected, type_ignores=[])
    exec(compile(selected_tree, str(origin), "exec", dont_inherit=True, optimize=0), namespace)
    require(namespace["LOW"] == 0xC01000 and namespace["HIGH"] == 0x4000000
            and namespace["VA"] == 0x40200000 and namespace["SEED"] == 2026121208,
            "fixed default-layout fixtures")
    return namespace, inventory


class CaseInventory:
    def __init__(self, fixture):
        self.f = fixture
        self.cases, self.names, self.histories = [], set(), []

    def check(self, kind, name, request, before, *, reply_size=None, phase="contract", lifetime=None):
        require(kind == "map", "only map cases; shadow/native Campaign is excluded")
        require(name not in self.names and len(self.cases) < MAX_CASES, "unique bounded case inventory")
        self.names.add(name)
        rsize = 32 if reply_size is None else reply_size
        reply = self.f["pattern"](rsize, 0xA7)
        require(type(request) is bytes and type(before) is bytes and 0 <= rsize <= 64
                and len(request) <= 4096 and len(before) <= 4096, "bounded ordinary fixture roots")
        status, wanted_reply, wanted_state = self.f["map_model"](request, reply, before)
        require(type(status) is int and 0 <= status < (1 << 32), "oracle u32")
        require(len(wanted_reply) == rsize and len(wanted_state) == len(before), "oracle root extents")
        self.cases.append({"name": name, "phase": phase, "lifetime": lifetime,
                           "roots": (request, reply, before),
                           "expected_status": status, "expected_roots": (request, wanted_reply, wanted_state)})
        return status, wanted_reply, wanted_state


def projected_transition_cases(c):
    """Map-only projection of original transition fixtures, with no shadow call."""
    f = c.f
    book, tr, admit, words, word = (f[x] for x in ("book", "transition", "admit", "words", "word"))
    low, high, page, va, maximum = (f[x] for x in ("LOW", "HIGH", "PAGE", "VA", "U64"))
    empty = book()
    for op in f["MAP_BITS"]:
        for first, count in ((0, 1), (63, 1), (31, 2), (0, 64)):
            c.check("map", f"map-phase-{op}-{first}-{count}-ledger",
                    tr(op, first, count, 1, [high - (i + 1) * page for i in range(count)]), empty)
    for op in f["PROTECT_BITS"]:
        for first, count in ((0, 1), (63, 1), (31, 2), (0, 64)):
            c.check("map", f"protect-phase-{op}-{first}-{count}-ledger",
                    tr(op, first, count, 17), book([low + i * page for i in range(64)], 17))
    sparse = [0] * 64
    sparse[0], sparse[31], sparse[63] = low, high - page, low + page
    for label, first, count, before in (
        ("holes", 0, 64, book(sparse, 12)), ("last", 63, 1, book(sparse, 12)),
        ("all", 0, 64, book([low + i * page for i in range(64)], 12))):
        c.check("map", "unmap-" + label + "-ledger", tr(2, first, count, 12), before)
    c.check("map", "numeric-low-bound-ledger", tr(1, 0, 1, 1, [low]), empty)
    c.check("map", "numeric-high-last-page-ledger", tr(1, 0, 1, 1, [high - page]), empty)
    c.check("map", "unmap-empty-direct-transition-ledger", tr(2, 0, 1, 1), empty)
    owned = book([low, 0, high - page], 6)
    for label, request, state in (
        ("range-first", tr(1, 64, 1, 1, [low]), empty), ("range-empty", tr(2, 0, 0, 1), empty),
        ("range-last", tr(2, 63, 2, 1), empty), ("short-header", words(2, 0), empty),
        ("missing-frame", tr(1, 0, 1, 1), empty), ("extra-frame", tr(2, 0, 1, 1, [low]), empty),
        ("stale-generation", tr(2, 0, 1, 5), owned),
        ("generation-exhausted", tr(2, 0, 1, maximum), book([low], maximum)),
        ("occupied-slot", tr(1, 0, 1, 6, [low + page]), owned),
        ("owner-already-present", tr(1, 1, 1, 6, [low]), owned),
        ("duplicate-proposal", tr(1, 0, 2, 1, [low, low]), empty),
        ("proposal-below", tr(1, 0, 1, 1, [low - page]), empty),
        ("proposal-at-end", tr(1, 0, 1, 1, [high]), empty),
        ("proposal-misaligned", tr(1, 0, 1, 1, [low + 1]), empty),
        ("protect-hole", tr(3, 1, 1, 6), owned)):
        c.check("map", "transition-refusal-" + label, request, state)
    prefix = book([low, low + page, 0, low + 2 * page], 23)
    status, reply, _ = c.check("map", "partial-protect-admission", admit(10, va, 4 * page, 1), prefix)
    require(status == 0 and struct.unpack("<4Q", reply) == (0, (-12) & maximum, 0, 2), "original partial prefix")
    c.check("map", "partial-protect-retained-prefix-ledger", tr(3, 0, 2, 23), prefix)


def additional_boundaries(c):
    f = c.f
    book, tr, admit, word, words = (f[x] for x in ("book", "transition", "admit", "word", "words"))
    low, high, page, maximum = (f[x] for x in ("LOW", "HIGH", "PAGE", "U64"))
    empty, full = book(), book([low + i * page for i in range(64)], 19)
    for count in range(1, 65):
        c.check("map", f"span-map-{count}", tr(1, 0, count, 1, [low + i * page for i in range(count)]), empty,
                phase="all-page-spans")
        c.check("map", f"span-protect-{count}", tr(3, 0, count, 19), full, phase="all-page-spans")
        c.check("map", f"span-unmap-{count}", tr(2, 0, count, 19), full, phase="all-page-spans")
    for index in range(4):
        value = struct.unpack_from("<Q", empty, index * 8)[0]
        for bit in range(64):
            c.check("map", f"book-header-word-{index}-bit-{bit}", admit(),
                    word(empty, index, value ^ (1 << bit)), phase="header-bits")
    for bit in range(64):
        c.check("map", f"opcode-bit-{bit}", words(1 << bit), empty, phase="opcode-bits")
    for generation in (1, 2, (1 << 63), maximum - 1, maximum):
        state = book([low], generation)
        for expected in sorted({0, 1, generation, maximum}):
            c.check("map", f"epoch-{generation}-expected-{expected}", tr(2, 0, 1, expected), state,
                    phase="epoch-boundaries")
    for first, count in ((maximum, 1), (0, maximum), (maximum, maximum), (63, maximum), (64, 1)):
        c.check("map", f"wrapped-range-{first}-{count}", tr(2, first, count, 1), empty,
                phase="wrapped-ranges")
    # Simultaneous malformed shapes exercise unchanged refusal precedence.
    for rsize in (0, 1, 31, 33):
        c.check("map", f"reply-precedence-{rsize}", b"", b"", reply_size=rsize, phase="shape-precedence")
    c.check("map", "request-precedence-before-state", b"", b"", phase="shape-precedence")
    c.check("map", "state-precedence-before-opcode", words(maximum), b"", phase="shape-precedence")


def projected_histories(c):
    """Preserve original map requests and RNG consumption; omit shadow execution."""
    f = c.f
    book, tr, admit, decode = (f[x] for x in ("book", "transition", "admit", "decode_book"))
    low, high, page, va = (f[x] for x in ("LOW", "HIGH", "PAGE", "VA"))
    for seed in range(6):
        rng = random.Random(f["SEED"] + seed)
        ledger, published = book(), 0
        reserved = set(range(low, low + 6 * page, page))
        lifetime = "original-map-history-" + str(seed)
        for step in range(48):
            generation, frames = decode(ledger)
            choice = rng.randrange(10)
            prot = rng.choice(tuple(f["MAP_PHASE"]))
            if choice < 5:
                request = admit(length=rng.randrange(1, 8 * page + 1), prot=prot)
            else:
                first = rng.randrange(64)
                nr = 10 if choice < 8 else 11
                request = admit(nr, va + first * page, rng.randrange(1, min(8, 64 - first) * page + 1), prot)
            label = f"history-{seed}-{step}"
            _, reply, _ = c.check("map", label + "-admit", request, ledger, phase="lifetime", lifetime=lifetime)
            _, value, first, count = struct.unpack("<4Q", reply)
            if not count:
                continue
            nr = struct.unpack_from("<Q", request, 8)[0]
            op = f["MAP_PHASE"][prot] if nr == 9 else f["PROTECT_PHASE"][prot] if nr == 10 else 2
            chosen = []
            if op in f["MAP_BITS"]:
                available = sorted(set(range(low, high, page)) - set(frames) - reserved)
                chosen = rng.sample(available, count)
            status, _, ledger = c.check("map", label + "-transition",
                tr(op, first, count, generation, chosen), ledger, phase="lifetime", lifetime=lifetime)
            require(status == 0, "original map-history transition")
            # The old history consumes one RNG draw for each occupied PTE's A/D
            # bits here. Keep those draws so later map fixtures are unchanged.
            for frame in frames:
                if frame:
                    rng.choice((0, 0x20, 0x40, 0x60))
            published += 1
            now_generation, now_frames = decode(ledger)
            require(now_generation == generation + 1 and not reserved.intersection(now_frames),
                    "pure history oracle generation/reserved boundary")
            if step % 13 == 0:
                status, _, same = c.check("map", label + "-stale-replay",
                    tr(2, first, count, generation), ledger, phase="lifetime", lifetime=lifetime)
                require(status == 9 and same == ledger, "pure history oracle stale refusal")
        generation, frames = decode(ledger)
        if any(frames):
            status, _, ledger = c.check("map", f"history-{seed}-final-unmap",
                tr(2, 0, 64, generation), ledger, phase="lifetime", lifetime=lifetime)
            require(status == 0 and decode(ledger)[1] == [0] * 64, "pure history final clear")
            published += 1
        c.histories.append({"lifetime": lifetime, "seed": f["SEED"] + seed, "admission_steps": 48,
                            "ledger_transitions": published, "final_generation": decode(ledger)[0],
                            "final_book": identity(ledger), "shadow_provider_executed": False,
                            "physical_pages_freed": False})


class Buffer:
    def __init__(self, payload, number, allocation_id):
        self.label = LABELS[number]
        self.length = len(payload)
        self.prefix = bytes((0x41 + number * 17 + i) & 255 for i in range(GUARD_BYTES))
        self.suffix = bytes((0xC1 + number * 11 + i) & 255 for i in range(GUARD_BYTES))
        self.storage = bytearray(self.prefix + payload + self.suffix)
        self.allocation_id = allocation_id

    def payload(self):
        return bytes(self.storage[GUARD_BYTES:GUARD_BYTES + self.length])

    def snapshot(self):
        return {"allocation_id": self.allocation_id, "label": self.label,
                "payload_span": [GUARD_BYTES, GUARD_BYTES + self.length],
                "allocation_bytes": len(self.storage),
                "allocation_hex": bytes(self.storage).hex(), "payload_hex": self.payload().hex(),
                "prefix_hex": bytes(self.storage[:GUARD_BYTES]).hex(),
                "suffix_hex": bytes(self.storage[-GUARD_BYTES:]).hex()}

    def view(self, core, mutable):
        return core.View(self.storage, GUARD_BYTES, self.length, mutable, self.label)

    def check_guard(self):
        require(bytes(self.storage[:GUARD_BYTES]) == self.prefix and
                bytes(self.storage[-GUARD_BYTES:]) == self.suffix, "guard bytes changed")


class AccessObserver:
    """Read-only profiling hook on the exact core's existing access_event call."""
    def __init__(self, core, machine):
        self.core, self.machine = core, machine
        self.events = bytearray()
        self.previous = None

    def profile(self, frame, event, arg):
        if event != "call" or frame.f_code is not self.core.Machine.access_event.__code__:
            return
        local = frame.f_locals
        if local.get("self") is not self.machine:
            return
        kind, view, position, value = (local[key] for key in ("kind", "view", "position", "value"))
        require(kind in ("read", "write") and view.label in LABELS and view.start == GUARD_BYTES,
                "observed original access-event shape")
        require(type(position) is int and 0 <= position < 65536 and type(value) is int and 0 <= value < 256,
                "bounded observed octet event")
        reread = False
        cursor = frame.f_back
        while cursor is not None:
            if cursor.f_code is self.core.Machine.call_internal.__code__:
                frame_local = cursor.f_locals
                if (frame_local.get("self") is self.machine
                        and frame_local.get("name") == "anon_map_transition"
                        and frame_local.get("block_name") == "outlined_transition_entry"):
                    reread = True
                    break
            cursor = cursor.f_back
        require(len(self.events) // EVENT.size < MAX_EVENTS_PER_CALL, "access journal bound")
        self.events.extend(EVENT.pack(0 if kind == "read" else 1, LABELS.index(view.label),
                                      position, value, int(reread)))

    def __enter__(self):
        self.previous = sys.getprofile()
        require(self.previous is None, "refuse to replace an existing Python profiler")
        sys.setprofile(self.profile)
        return self

    def __exit__(self, kind, value, traceback):
        sys.setprofile(self.previous)
        return False


def check_journal(raw, before_payloads, after_payloads, receipt):
    require(len(raw) % EVENT.size == 0, "complete access journal records")
    current = [bytearray(value) for value in before_payloads]
    reads, writes, marked = Counter(), Counter(), []
    original_hash = hashlib.sha256()
    for index, (kind, root, offset, value, marker) in enumerate(EVENT.iter_unpack(raw)):
        require(kind in (0, 1) and root in range(3) and marker in (0, 1)
                and offset < len(current[root]), "access journal domain")
        label = LABELS[root]
        if kind == 0:
            require(current[root][offset] == value, "observed read disagrees with retained byte sequence")
            reads[label] += 1
        else:
            require(root != 0, "readonly request write")
            current[root][offset] = value
            writes[label] += 1
        original_hash.update(f"{'read' if kind == 0 else 'write'}:{label}:{GUARD_BYTES + offset}:{value}\n".encode("ascii"))
        if marker:
            marked.append(index)
    require(tuple(bytes(value) for value in current) == tuple(after_payloads),
            "replayed access events reproduce complete after payloads")
    require(dict(sorted(reads.items())) == receipt["buffer_byte_reads"] and
            dict(sorted(writes.items())) == receipt["buffer_byte_writes"] and
            original_hash.hexdigest() == receipt["access_event_sha256"],
            "independent event observer matches unchanged core counters/hash")
    return marked


def normalize_reread(raw, expected, request):
    records = list(EVENT.iter_unpack(raw))
    indices = [i for i, record in enumerate(records) if record[4]]
    require(len(indices) == (8 if expected else 0), "exact extra opcode read count")
    if expected:
        require(indices == list(range(indices[0], indices[0] + 8)), "contiguous extra read")
        for offset, index in enumerate(indices):
            require(records[index] == (0, 0, offset, request[offset], 1),
                    "only the planned request opcode bytes may be removed")
        prior_request_reads = [row for row in records[:indices[0]] if row[0:2] == (0, 0)]
        require(prior_request_reads == [(0, 0, i, request[i], 0) for i in range(8)],
                "extra read follows exactly the original opcode read")
        require(all(row[0] == 0 for row in records[:indices[0]]), "no write before reread")
    return b"".join(EVENT.pack(*row) for row in records if not row[4])


class Campaign:
    def __init__(self, core, programs, fixture, trace):
        self.core, self.programs, self.fixture, self.trace = core, programs, fixture, trace
        self.counts = Counter()
        self.statuses = {name: Counter() for name in programs}
        self.phase_counts = Counter()
        self.lifetime_buffers = {}
        self.max_steps = {name: 0 for name in programs}
        self.max_depth = {name: 0 for name in programs}
        self.total_steps = Counter()
        self.trace_rows, self.trace_uncompressed_bytes = 0, 0

    def emit(self, row):
        raw = json_bytes(row)
        require(self.trace_uncompressed_bytes + len(raw) <= MAX_RAW_TRACE_BYTES, "raw trace byte bound")
        self.trace.write(raw)
        self.trace_uncompressed_bytes += len(raw)
        self.trace_rows += 1

    def buffers(self, variant, case):
        request, reply, before = case["roots"]
        tag = f"{variant}:{case['name']}"
        roots = [Buffer(request, 0, tag + ":request"), Buffer(reply, 1, tag + ":reply")]
        lifetime = case["lifetime"]
        if lifetime is None:
            state = Buffer(before, 2, tag + ":state")
        else:
            key = (variant, lifetime)
            if key not in self.lifetime_buffers:
                self.lifetime_buffers[key] = Buffer(before, 2, variant + ":" + lifetime + ":persistent-state")
            state = self.lifetime_buffers[key]
            require(state.payload() == before, "persistent state differs from independently planned predecessor")
        roots.append(state)
        require(all(left.storage is not right.storage for i, left in enumerate(roots)
                    for right in roots[i + 1:]), "ordinary case allocations must be distinct")
        return roots

    def check(self, number, case):
        row = {"kind": "ordinary_differential", "index": number, "name": case["name"],
               "phase": case["phase"], "lifetime": case["lifetime"],
               "before_payloads": [raw.hex() for raw in case["roots"]],
               "expected_status": case["expected_status"],
               "expected_after_payloads": [raw.hex() for raw in case["expected_roots"]],
               "variants": {}}
        actual_roots, journals = {}, {}
        try:
            for variant, program in self.programs.items():
                roots = self.buffers(variant, case)
                before = [root.snapshot() for root in roots]
                machine = self.core.Machine(program)
                observer = AccessObserver(self.core, machine)
                observed = {"allocations_before": before, "allocation_disjointness": "three distinct bytearray objects",
                            "export_call_started": True}
                row["variants"][variant] = observed
                self.counts[variant + "_export_attempts"] += 1
                try:
                    with observer:
                        status = machine.call_export(EXPORT, [root.view(self.core, i > 0)
                                                               for i, root in enumerate(roots)])
                    observed["export_call_returned"] = True
                    observed["status"] = status
                    self.counts[variant + "_export_returns"] += 1
                except BaseException as exc:
                    observed["export_call_returned"] = False
                    observed["error"] = {"type": type(exc).__name__, "message": str(exc)}
                    raise
                finally:
                    observed["allocations_after"] = [root.snapshot() for root in roots]
                    observed["source_model"] = machine.receipt()
                    observed["access_events_hex"] = bytes(observer.events).hex()
                    observed["access_events"] = identity(bytes(observer.events))
                require(type(status) is int and status == case["expected_status"], "oracle u32 return: " + variant)
                values = tuple(root.payload() for root in roots)
                require(values == case["expected_roots"], "whole buffer oracle: " + variant)
                require(bytes(roots[0].storage).hex() == before[0]["allocation_hex"], "complete readonly allocation")
                for root in roots:
                    root.check_guard()
                journal = bytes(observer.events)
                check_journal(journal, case["roots"], values, observed["source_model"])
                require(observed["source_model"]["loans_created"] == 0
                        and observed["source_model"]["loans_ended"] == 0, "unchanged no-loan component")
                actual_roots[variant], journals[variant] = values, journal
                self.statuses[variant][str(status)] += 1
                self.total_steps[variant] += machine.steps
                self.max_steps[variant] = max(self.max_steps[variant], machine.steps)
                self.max_depth[variant] = max(self.max_depth[variant], machine.depth_peak)
                self.counts["complete_allocation_bytes_compared"] += sum(len(root.storage) for root in roots)
            request, reply, state = case["roots"]
            valid_phase = (len(reply) == 32 and len(request) >= 8
                           and self.fixture["decode_book"](state) is not None)
            extra = valid_phase and struct.unpack_from("<Q", request)[0] != 0
            require(normalize_reread(journals["original"], False, request) == journals["original"],
                    "original has no outlined marker")
            normalized = normalize_reread(journals["outlined"], extra, request)
            require(normalized == journals["original"], "all access events except the declared reread are byte-identical")
            require(actual_roots["original"] == actual_roots["outlined"], "complete differential output")
            old_entries = row["variants"]["original"]["source_model"]["function_entries"]
            new_entries = dict(row["variants"]["outlined"]["source_model"]["function_entries"])
            require(new_entries.pop("anon_map_transition", 0) == int(extra), "transition helper entry count")
            query = valid_phase and struct.unpack_from("<Q", request)[0] == 0
            require(new_entries.pop("anon_map_query", 0) == int(query), "query helper entry count")
            if extra:
                new_entries["read_req"] -= 1
                if not new_entries["read_req"]:
                    del new_entries["read_req"]
            require(new_entries == old_entries, "unchanged original helper call multiplicities")
            row["extra_request_reads"] = 8 if extra else 0
            row["normalized_event_identity"] = identity(normalized)
            row["status"] = "PASS"
            self.counts["completed_differential_cases"] += 1
            self.counts["extra_request_octet_reads"] += 8 if extra else 0
            self.phase_counts[case["phase"]] += 1
            self.emit(row)
        except BaseException as exc:
            row["status"] = "FAILED"
            row["error"] = {"type": type(exc).__name__, "message": str(exc)}
            try:
                self.emit(row)
            except BaseException:
                pass
            raise

    def aliases(self):
        for variant, program in self.programs.items():
            for pair in ((0, 1), (0, 2), (1, 2)):
                shared = bytearray((i * 19 + 0x35) & 255 for i in range(768))
                separate = bytearray((i * 23 + 0x73) & 255 for i in range(768))
                lengths = (64, 32, 544)
                starts = [32, 48, 64]
                roots = []
                for index in range(3):
                    storage = shared if index in pair else separate
                    roots.append(self.core.View(storage, starts[index], lengths[index], index > 0, LABELS[index]))
                before = (bytes(shared), bytes(separate))
                machine = self.core.Machine(program)
                self.counts["contract_attempts"] += 1
                row = {"kind": "caller_contract_refusal", "variant": variant, "pair": list(pair),
                       "views": [{"root": LABELS[i], "allocation": "shared" if i in pair else "separate",
                                  "span": [roots[i].start, roots[i].start + roots[i].length],
                                  "mutable": roots[i].mutable} for i in range(3)],
                       "allocations_before_hex": [value.hex() for value in before]}
                try:
                    machine.call_export(EXPORT, roots)
                except self.core.ContractRefusal as exc:
                    require("mutable view alias" in str(exc), "expected original alias contract refusal")
                    require(not machine.function_entries and machine.steps == 0
                            and not machine.read_counts and not machine.write_counts, "alias must refuse before entry")
                    require((bytes(shared), bytes(separate)) == before, "alias full allocations unchanged")
                    row.update(status="PRE_ENTRY_CONTRACT_REFUSAL", reason=str(exc),
                               allocations_after_hex=[bytes(shared).hex(), bytes(separate).hex()],
                               source_model=machine.receipt())
                    self.counts["contract_refusals"] += 1
                    self.emit(row)
                except BaseException as exc:
                    row.update(status="FAILED", error={"type": type(exc).__name__, "message": str(exc)},
                               allocations_after_hex=[bytes(shared).hex(), bytes(separate).hex()],
                               source_model=machine.receipt())
                    self.emit(row)
                    raise
                else:
                    row.update(status="FAILED", error={"type": "UnexpectedAdmission", "message": "alias entered"},
                               allocations_after_hex=[bytes(shared).hex(), bytes(separate).hex()],
                               source_model=machine.receipt())
                    self.emit(row)
                    raise ValueError("caller alias unexpectedly admitted")


def select_shard(inventory, shard_index):
    """Partition only after the complete original fixture/RNG construction."""
    require(type(shard_index) is int and 0 <= shard_index < SHARD_COUNT,
            "exact shard index0,1,2")
    require(len(inventory.cases) == 1190 and len(inventory.histories) == 6,
            "unchanged complete planned inventory")
    assignment, history_rows = {}, []
    for ordinal, history in enumerate(inventory.histories):
        lifetime, seed = history["lifetime"], history["seed"]
        require(lifetime == "original-map-history-" + str(ordinal)
                and type(seed) is int and seed == 2026121208 + ordinal,
                "exact original six history identities and actual planned seeds")
        require(lifetime not in assignment, "unique complete history")
        destination = seed % SHARD_COUNT
        assignment[lifetime] = destination
        history_rows.append({"history_ordinal": ordinal, "lifetime": lifetime,
                             "seed": seed, "shard_index": destination})
    require(all(sum(row["shard_index"] == index for row in history_rows) == 2
                for index in range(SHARD_COUNT)), "exactly two whole histories per shard")
    selected, seen_histories = [], set()
    all_counts = [0, 0, 0]
    for number, case in enumerate(inventory.cases, 1):
        lifetime = case["lifetime"]
        if lifetime is None:
            destination = (number - 1) % SHARD_COUNT
        else:
            require(lifetime in assignment, "every case names a complete original history")
            destination = assignment[lifetime]
            seen_histories.add(lifetime)
        all_counts[destination] += 1
        if destination == shard_index:
            selected.append((number, case))
    require(seen_histories == set(assignment) and tuple(all_counts) == SHARD_CASE_COUNTS,
            "full1190-case partition including every history")
    selected_histories = [history for history in inventory.histories
                          if assignment[history["lifetime"]] == shard_index]
    require(len(selected_histories) == 2 and len(selected) == SHARD_CASE_COUNTS[shard_index],
            "closed selected partition")
    selection = {
        "schema": "heptakernel.anon-map-outlined-source-shard-selection.v1",
        "shard_count": SHARD_COUNT, "shard_index": shard_index,
        "original_full_fixture_inventory": ORIGINAL_FULL_INVENTORY_ID,
        "full_planned_differential_cases": len(inventory.cases),
        "selected_planned_differential_cases": len(selected),
        "global_ordinal_base": 1,
        "nonhistory_rule": "(global ordinal - 1) modulo3",
        "history_rule": "whole original history assigned by its actual planned seed modulo3",
        "all_history_assignments": history_rows,
        "selected_global_ordinals": [number for number, case in selected],
        "selected_case_names": [case["name"] for number, case in selected],
        "selected_histories": selected_histories,
        "planned_pre_entry_alias_attempts": 6 if shard_index == 0 else 0,
        "global_relative_order_preserved": True,
        "complete_original_fixture_and_RNG_construction_before_selection": True,
        "cross_shard_model_state_or_checkpoint_used": False,
        "combined_union_qualified": False,
    }
    return selected, selected_histories, selection


def planned_rows(cases):
    return [{"index": i + 1, "name": case["name"], "phase": case["phase"],
             "lifetime": case["lifetime"], "root_lengths": list(map(len, case["roots"])),
             "before_payloads": [value.hex() for value in case["roots"]],
             "expected_status": case["expected_status"],
             "expected_after_payloads": [value.hex() for value in case["expected_roots"]]}
            for i, case in enumerate(cases)]


def check_saved_allocation(row, payload, number, expected_id):
    prefix = bytes((0x41 + number * 17 + i) & 255 for i in range(GUARD_BYTES))
    suffix = bytes((0xC1 + number * 11 + i) & 255 for i in range(GUARD_BYTES))
    raw = bytes.fromhex(row["allocation_hex"])
    require(row["allocation_id"] == expected_id and row["label"] == LABELS[number]
            and row["payload_span"] == [GUARD_BYTES, GUARD_BYTES + len(payload)]
            and row["allocation_bytes"] == len(raw) == len(payload) + 2 * GUARD_BYTES,
            "saved allocation identity/shape")
    require(raw == prefix + payload + suffix and row["payload_hex"] == payload.hex()
            and row["prefix_hex"] == prefix.hex() and row["suffix_hex"] == suffix.hex(),
            "complete saved allocation and actual guard observations")
    return raw


def replay_saved_trace(path, inventory, fixture, *, global_ordinals, alias_attempts, history_count):
    """Read the entire selected stream; integer/buffer evidence only, no HIA calls."""
    require(len(global_ordinals) == len(inventory)
            and global_ordinals == sorted(set(global_ordinals))
            and all(type(number) is int and 1 <= number <= 1190 for number in global_ordinals)
            and alias_attempts in (0, 6) and history_count == 2,
            "exact selected global order and whole-history/alias domain")
    ordinary, aliases, extra_reads = 0, 0, 0
    uncompressed = hashlib.sha256()
    byte_count = 0
    persistent = {}
    statuses = {name: Counter() for name in ("original", "outlined")}
    phase_counts, total_steps = Counter(), Counter()
    max_steps = {name: 0 for name in statuses}
    max_depth = {name: 0 for name in statuses}
    with gzip.open(path, "rb") as stream:
        for raw in stream:
            require(raw.endswith(b"\n") and raw.strip(), "complete nonblank trace row")
            uncompressed.update(raw)
            byte_count += len(raw)
            require(byte_count <= MAX_RAW_TRACE_BYTES, "saved raw trace bound")
            row = exact_json(raw)
            if row["kind"] == "ordinary_differential":
                require(aliases == 0 and ordinary < len(inventory), "ordered ordinary trace inventory")
                case = inventory[ordinary]
                require(row["index"] == global_ordinals[ordinary] and row["name"] == case["name"]
                        and row["phase"] == case["phase"] and row["lifetime"] == case["lifetime"]
                        and row["status"] == "PASS", "saved case/order")
                require(row["before_payloads"] == [value.hex() for value in case["roots"]]
                        and row["expected_status"] == case["expected_status"]
                        and row["expected_after_payloads"] == [value.hex() for value in case["expected_roots"]],
                        "saved complete oracle roots")
                wanted = fixture["map_model"](*case["roots"])
                require(wanted == (case["expected_status"], case["expected_roots"][1], case["expected_roots"][2]),
                        "fresh pure-oracle readback")
                require(set(row["variants"]) == {"original", "outlined"}, "exact source variants")
                journals = {}
                for variant in ("original", "outlined"):
                    observed = row["variants"][variant]
                    require(observed["export_call_started"] is True and observed["export_call_returned"] is True
                            and observed["status"] == case["expected_status"], "saved source return")
                    for index in range(3):
                        if index == 2 and case["lifetime"] is not None:
                            aid = variant + ":" + case["lifetime"] + ":persistent-state"
                        else:
                            aid = f"{variant}:{case['name']}:{LABELS[index]}"
                        before = check_saved_allocation(observed["allocations_before"][index],
                                                        case["roots"][index], index, aid)
                        after = check_saved_allocation(observed["allocations_after"][index],
                                                       case["expected_roots"][index], index, aid)
                        if index == 0:
                            require(before == after, "saved readonly allocation")
                        if index == 2 and case["lifetime"] is not None:
                            if aid in persistent:
                                require(persistent[aid] == before, "saved persistent allocation continuity")
                            persistent[aid] = after
                    journal = bytes.fromhex(observed["access_events_hex"])
                    require(identity(journal) == observed["access_events"], "saved complete event bytes")
                    receipt = observed["source_model"]
                    check_journal(journal, case["roots"], case["expected_roots"], receipt)
                    require(receipt["function_entries"].get(EXPORT) == 1 and
                            receipt["step_limit"] == 2000000 and receipt["call_depth_limit"] == 32
                            and receipt["loans_created"] == receipt["loans_ended"] == 0,
                            "unchanged source-model receipt domain")
                    statuses[variant][str(observed["status"])] += 1
                    total_steps[variant] += receipt["steps"]
                    max_steps[variant] = max(max_steps[variant], receipt["steps"])
                    max_depth[variant] = max(max_depth[variant], receipt["maximum_call_depth"])
                    journals[variant] = journal
                request, reply, state = case["roots"]
                valid_phase = (len(reply) == 32 and len(request) >= 8 and
                               fixture["decode_book"](state) is not None)
                extra = valid_phase and struct.unpack_from("<Q", request)[0] != 0
                require(normalize_reread(journals["original"], False, request) == journals["original"],
                        "original saved access markers")
                normalized = normalize_reread(journals["outlined"], extra, request)
                require(normalized == journals["original"] and identity(normalized) == row["normalized_event_identity"]
                        and row["extra_request_reads"] == 8 * int(extra), "saved differential access relation")
                old_calls = row["variants"]["original"]["source_model"]["function_entries"]
                new_calls = dict(row["variants"]["outlined"]["source_model"]["function_entries"])
                require(new_calls.pop("anon_map_transition", 0) == int(extra) and
                        new_calls.pop("anon_map_query", 0) == int(valid_phase and not extra),
                        "saved outline helper entries")
                if extra:
                    new_calls["read_req"] -= 1
                    if not new_calls["read_req"]:
                        del new_calls["read_req"]
                require(new_calls == old_calls, "saved original helper counts")
                ordinary += 1
                phase_counts[case["phase"]] += 1
                extra_reads += 8 * int(extra)
            elif row["kind"] == "caller_contract_refusal":
                require(ordinary == len(inventory) and aliases < alias_attempts, "ordered caller contract inventory")
                variant = ("original", "outlined")[aliases // 3]
                pair = ((0, 1), (0, 2), (1, 2))[aliases % 3]
                require(row["variant"] == variant and row["pair"] == list(pair)
                        and row["status"] == "PRE_ENTRY_CONTRACT_REFUSAL"
                        and "mutable view alias" in row["reason"], "saved alias identity")
                shared = bytes((i * 19 + 0x35) & 255 for i in range(768))
                separate = bytes((i * 23 + 0x73) & 255 for i in range(768))
                expected_views = [{"root": LABELS[i], "allocation": "shared" if i in pair else "separate",
                                   "span": [[32, 96], [48, 80], [64, 608]][i], "mutable": i > 0}
                                  for i in range(3)]
                require(row["views"] == expected_views and
                        row["allocations_before_hex"] == row["allocations_after_hex"] ==
                        [shared.hex(), separate.hex()], "complete saved alias allocations")
                receipt = row["source_model"]
                require(receipt["steps"] == 0 and receipt["function_entries"] == {}
                        and receipt["block_entries"] == {} and receipt["operation_counts"] == {}
                        and receipt["buffer_byte_reads"] == receipt["buffer_byte_writes"] == {},
                        "saved alias has zero source entry/effect")
                aliases += 1
            else:
                raise ValueError("unknown trace row")
    require(ordinary == len(inventory) and aliases == alias_attempts, "complete final selected saved trace")
    require(len(persistent) == 2 * history_count, "two source variants for every whole selected history")
    return {"ordinary_differential_cases": ordinary, "contract_refusals": aliases,
            "source_entries_and_returns": 2 * ordinary, "extra_request_octet_reads": extra_reads,
            "uncompressed_bytes": byte_count, "uncompressed_sha256": uncompressed.hexdigest(),
            "status_counts": {name: dict(sorted(value.items())) for name, value in statuses.items()},
            "phase_counts": dict(sorted(phase_counts.items())),
            "total_source_steps": dict(total_steps), "maximum_case_steps": max_steps,
            "maximum_case_depth": max_depth, "persistent_state_allocations": len(persistent),
            "additional_HIA_calls_during_readback": 0}


def inventory_directory(directory):
    result = {}
    for path in sorted(directory.rglob("*")):
        require(not path.is_symlink(), "output symlink")
        if path.is_file() and path.name != "report.json":
            result[path.relative_to(directory).as_posix()] = identity(path.read_bytes())
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT, help="checkout containing exact frozen input paths")
    parser.add_argument("--output", type=Path, required=True, help="fresh ordinary-model shard evidence directory")
    parser.add_argument("--shard-index", type=int, choices=(0, 1, 2), required=True,
                        help="one of the three fixed lifetime-preserving partitions")
    args = parser.parse_args()
    root, output = args.root.resolve(), args.output.resolve()
    own = Path(__file__).resolve()
    own_raw = own.read_bytes()
    owned_output = False
    raw_stream, trace, campaign = None, None, None
    report = {"schema": "heptakernel.anon-map-outlined-source-model-shard.v1", "status": "STARTING",
              "shard_count": SHARD_COUNT, "shard_index": args.shard_index,
              "combined_union_qualified": False,
              "execution_scope": "original17640 Python source model on ordinary allocated bytearrays",
              "executions": {"author_processes": 0, "native_compilers": 0, "linkers": 0,
                             "native_subject_entries": 0, "native_library_loads": 0,
                             "providers": 0, "guests": 0, "privileged_operations": 0},
              "host_python": {"version": sys.version, "executable": sys.executable}}
    try:
        require(sys.flags.isolated == 1 and sys.flags.no_site == 1 and sys.dont_write_bytecode
                and sys.flags.optimize == 0, "run Python with -I -S -B and without optimization")
        require(sys.version_info[:2] == (3, 12), "fixed Python3.12 source-model fixture environment")
        require(not output.exists(), "output directory must be fresh")
        require((root / SELF_PATH).resolve() == own, "driver must occupy its declared checkout path")
        saved = read_inputs(root)
        original_driver_raw = (root / ORIGINAL_DRIVER_PATH).read_bytes()
        require(identity(original_driver_raw) == ORIGINAL_DRIVER_ID, "unchanged original driver baseline")
        require((root / SELF_PATH).read_bytes() == own_raw, "driver initial readback")
        output.mkdir(parents=True)
        owned_output = True
        for name, raw in saved.items():
            write_checked(output / "inputs" / name, raw)
        write_checked(output / "inputs" / SELF_PATH, own_raw)
        write_checked(output / "inputs" / ORIGINAL_DRIVER_PATH, original_driver_raw)
        report["source_inputs"] = {name: identity(raw) for name, raw in saved.items()}
        report["source_inputs"][ORIGINAL_DRIVER_PATH] = identity(original_driver_raw)
        report["driver"] = {"path": SELF_PATH, **identity(own_raw)}
        fixture, selected = load_pure_fixture(saved[FIXTURE_PATH], root / FIXTURE_PATH)
        selection_raw = json_bytes({
            "source": identity(saved[FIXTURE_PATH]), "constants": list(CONSTANTS),
            "functions": list(FUNCTIONS), "selected_nodes": selected,
            "whole_fixture_module_imported": False, "native_Campaign_selected": False,
            "original_build_helper_imported": False})
        write_checked(output / "fixture-selection.json", selection_raw)
        inventory = CaseInventory(fixture)
        fixture["admission_cases"](inventory)
        projected_transition_cases(inventory)
        additional_boundaries(inventory)
        projected_histories(inventory)
        require(0 < len(inventory.cases) <= MAX_CASES and len(inventory.histories) == 6,
                "bounded fixture inventory")
        plan_raw = json_bytes({"schema": "heptakernel.anon-map-outlined-fixture-inventory.v1",
                              "cases": planned_rows(inventory.cases), "histories": inventory.histories,
                              "ordinary_case_count": len(inventory.cases), "planned_alias_attempts": 6})
        require(identity(plan_raw) == ORIGINAL_FULL_INVENTORY_ID,
                "whole original1190-case inventory, histories and RNG plan unchanged")
        write_checked(output / "fixture-inventory.json", plan_raw)
        selected, selected_histories, selection = select_shard(inventory, args.shard_index)
        shard_selection_raw = json_bytes(selection)
        write_checked(output / "shard-selection.json", shard_selection_raw)
        selected_cases = [case for number, case in selected]
        global_ordinals = [number for number, case in selected]
        alias_attempts = 6 if args.shard_index == 0 else 0
        core = load_core(saved[CORE_PATH], root / CORE_PATH)
        programs = {"original": core.parse_program(saved[OLD_PATH]),
                    "outlined": core.parse_program(saved[NEW_PATH])}
        for name, program in programs.items():
            require(program.exports == (EXPORT,), "same single public export")
            function = program.functions[EXPORT]
            require(tuple(ty for _, ty in function.params) == ("readbuf", "mutbuf", "mutbuf")
                    and function.result == "u32" and function.effects == frozenset(("read", "write", "trap")),
                    "unchanged public source ABI")
        report["source_structure"] = {name: program.structure for name, program in programs.items()}
        report["verified_python_loads"] = {
            "model_core": identity(saved[CORE_PATH]),
            "fixture_selected_from_complete_raw": identity(saved[FIXTURE_PATH]),
            "model_loaded_from_same_verified_bytes": True,
            "core_primitives_or_validator_changed": False,
            "source_model_controls_rerun": False,
            "new_interpreter_implemented": False}
        raw_stream = (output / "cases.jsonl.gz").open("xb")
        trace = gzip.GzipFile(filename="", mode="wb", fileobj=raw_stream, compresslevel=6, mtime=0)
        campaign = Campaign(core, programs, fixture, trace)
        for completed_in_shard, (number, case) in enumerate(selected, 1):
            campaign.check(number, case)
            if completed_in_shard % 25 == 0 or completed_in_shard == len(selected):
                print(json.dumps({"event": "SOURCE_MODEL_SHARD_PROGRESS",
                                  "shard_count": SHARD_COUNT, "shard_index": args.shard_index,
                                  "last_global_ordinal": number,
                                  "completed_differential_cases": campaign.counts["completed_differential_cases"],
                                  "original_returns": campaign.counts["original_export_returns"],
                                  "outlined_returns": campaign.counts["outlined_export_returns"],
                                  "planned_differential_cases": len(selected),
                                  "full_planned_differential_cases": len(inventory.cases)},
                                 sort_keys=True), flush=True)
        if alias_attempts:
            campaign.aliases()
        trace.close()
        trace = None
        raw_stream.flush()
        raw_stream.close()
        raw_stream = None
        replay = replay_saved_trace(output / "cases.jsonl.gz", selected_cases, fixture,
                                    global_ordinals=global_ordinals, alias_attempts=alias_attempts,
                                    history_count=len(selected_histories))
        require(replay["ordinary_differential_cases"] == campaign.counts["completed_differential_cases"]
                and replay["contract_refusals"] == campaign.counts["contract_refusals"] ==
                campaign.counts["contract_attempts"] == alias_attempts
                and replay["extra_request_octet_reads"] == campaign.counts["extra_request_octet_reads"]
                and replay["phase_counts"] == dict(sorted(campaign.phase_counts.items())),
                "saved trace count readback")
        for variant in programs:
            require(campaign.counts[variant + "_export_attempts"] ==
                    campaign.counts[variant + "_export_returns"] == len(selected)
                    and replay["status_counts"][variant] == dict(sorted(campaign.statuses[variant].items()))
                    and replay["total_source_steps"][variant] == campaign.total_steps[variant]
                    and replay["maximum_case_steps"][variant] == campaign.max_steps[variant]
                    and replay["maximum_case_depth"][variant] == campaign.max_depth[variant],
                    "saved trace per-source receipt readback")
        require(campaign.trace_rows == len(selected) + alias_attempts
                and campaign.trace_uncompressed_bytes == replay["uncompressed_bytes"],
                "whole gzip row/byte readback")
        require(read_inputs(root) == saved and own.read_bytes() == own_raw
                and (root / ORIGINAL_DRIVER_PATH).read_bytes() == original_driver_raw,
                "all original inputs and baseline driver reread")
        expected_files = {"inputs/" + name: identity(raw) for name, raw in saved.items()}
        expected_files["inputs/" + SELF_PATH] = identity(own_raw)
        expected_files["inputs/" + ORIGINAL_DRIVER_PATH] = identity(original_driver_raw)
        expected_files["shard-selection.json"] = identity(shard_selection_raw)
        expected_files["fixture-selection.json"] = identity(selection_raw)
        expected_files["fixture-inventory.json"] = identity(plan_raw)
        expected_files["cases.jsonl.gz"] = identity((output / "cases.jsonl.gz").read_bytes())
        require(inventory_directory(output) == expected_files, "exact output file set and input snapshots")
        require((output / "fixture-inventory.json").read_bytes() == plan_raw, "full fixture inventory readback")
        require((output / "shard-selection.json").read_bytes() == shard_selection_raw, "complete shard selection readback")
        report.update({
            "status": "SOURCE_MODEL_DIFFERENTIAL_SHARD_PASS",
            "source_root": str(root), "source_input_count": len(saved) + 2,
            "original_driver_baseline": identity(original_driver_raw),
            "original_full_fixture_inventory": identity(plan_raw),
            "full_planned_differential_cases": len(inventory.cases),
            "shard_selection": identity(shard_selection_raw),
            "selected_global_ordinals": global_ordinals,
            "completed_differential_cases": len(selected),
            "source_model_export_entries": 2 * len(selected),
            "source_model_export_returns": 2 * len(selected),
            "pre_entry_alias_attempts": alias_attempts, "pre_entry_alias_refusals": alias_attempts,
            "counter_totals": dict(campaign.counts), "saved_trace_readback": replay,
            "ordinary_history_count": len(selected_histories), "histories": selected_histories,
            "full_planned_history_count": len(inventory.histories),
            "artifact_inventory": expected_files, "artifact_count": len(expected_files),
            "all_inputs_and_complete_artifacts_reread": True,
            "full_expected_actual_buffers_and_guards_saved": True,
            "full_ordered_access_journals_saved": True,
            "ordered_access_equality_claim": "Identical only after removing the eight independently identified transition rereads.",
            "native_or_full_runtime_qualified": False,
            "stack_budget_qualified": False,
            "remaining_component_policy_bytes": 76480,
            "component_reservation_bytes": 65536,
            "limitations": [
                "This is one fixed shard. All1190 cases require a separate whole-union saved-data review of all three successful shards.",
                "These are finite ordinary Python source-model observations, not native machine or full Linux equivalence.",
                "No source primitive, validator, compiler, profile, lock or alias precondition is changed.",
                "Aliasing refusals are caller-contract attempts and do not count as HIA entries or component returns.",
                "Request/reply/book stability and exclusive mutable roots are trusted caller preconditions.",
                "The map-only history projection retains old random draws but does not qualify the shadow provider.",
                "No physical allocator, zeroing, page table, hardware, process owner or kernel authority is exercised."
            ]})
        require(inventory_directory(output) == expected_files, "second complete artifact identity readback")
        require(read_inputs(root) == saved and own.read_bytes() == own_raw
                and (root / ORIGINAL_DRIVER_PATH).read_bytes() == original_driver_raw,
                "final complete source and baseline driver identity readback")
        report_raw = json_bytes(report)
        write_checked(output / "report.json", report_raw)
        require((output / "report.json").read_bytes() == report_raw, "final report bytes")
        print(json.dumps({"status": report["status"], "shard_index": args.shard_index,
                          "shard_count": SHARD_COUNT, "cases": len(selected),
                          "full_planned_cases": len(inventory.cases),
                          "source_entries": report["source_model_export_entries"],
                          "alias_refusals": alias_attempts, "report": identity(report_raw)}, sort_keys=True))
        return 0
    except BaseException as exc:
        errors = []
        # A partially written or not-finally-read-back PASS must be removed
        # before any fallible secondary inventory or failure receipt work.
        if owned_output:
            try:
                (output / "report.json").unlink(missing_ok=True)
            except BaseException as cleanup:
                errors.append({"stage": "remove_unverified_report", "type": type(cleanup).__name__,
                               "message": str(cleanup)})
        for label, stream in (("gzip", trace), ("raw_stream", raw_stream)):
            if stream is not None:
                try:
                    stream.close()
                except BaseException as closing:
                    errors.append({"stage": "close_" + label, "type": type(closing).__name__,
                                   "message": str(closing)})
        report.update(status="FAILED", error={"type": type(exc).__name__, "message": str(exc)},
                      cleanup_errors=errors)
        if campaign is not None:
            report["partial_counters"] = dict(campaign.counts)
        if owned_output:
            try:
                report["partial_artifact_inventory"] = inventory_directory(output)
            except BaseException as reading:
                errors.append({"stage": "failure_inventory", "type": type(reading).__name__,
                               "message": str(reading)})
            try:
                write_checked(output / "report.json", json_bytes(report))
            except BaseException as writing:
                errors.append({"stage": "failure_receipt", "type": type(writing).__name__,
                               "message": str(writing)})
                try:
                    (output / "report.json").unlink(missing_ok=True)
                except BaseException as cleanup:
                    errors.append({"stage": "remove_partial_failure", "type": type(cleanup).__name__,
                                   "message": str(cleanup)})
        print(json.dumps({"status": "FAILED", "error": report["error"], "cleanup_errors": errors},
                         sort_keys=True), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
