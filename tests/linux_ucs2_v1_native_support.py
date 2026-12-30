#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Owned memory and sealed native library transport for UCS-2 qualification."""
from __future__ import annotations
import ast, ctypes as C, fcntl, hashlib, json, os, sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import hia_primitives_native as native
import linux_ucs2_v1_replay_audit as replay_audit
from hia_link_views_support import GuardedView
MASK = (1 << 64) - 1
BAD = (-256) & MASK
CONVERT = "native_linux_ucs2_as_utf8_v1"
COMPARE = "native_linux_ucs2_strncmp_v1"
SEAL_NAMES = ("F_SEAL_WRITE", "F_SEAL_GROW", "F_SEAL_SHRINK", "F_SEAL_SEAL")

def require(value, message):
    if not value: raise ValueError(message)

def sha(raw): return hashlib.sha256(raw).hexdigest()
def identity(path): return native.identity(Path(path))
def save(path, value):
    Path(path).write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")

def strict(raw):
    def unique(pairs):
        value = {}
        for key, item in pairs:
            require(key not in value, "Duplicate JSON key")
            value[key] = item
        return value
    return json.loads(raw, object_pairs_hook=unique)

def local_imports(paths):
    pending = list(paths); found = set()
    while pending:
        path = Path(pending.pop()).resolve()
        if path in found: continue
        require(path.is_file() and path.is_relative_to(ROOT), "Missing local source: " + str(path))
        found.add(path)
        if path.suffix != ".py": continue
        for node in ast.walk(ast.parse(path.read_bytes())):
            names = ([x.name for x in node.names] if isinstance(node, ast.Import) else
                     [node.module] if isinstance(node, ast.ImportFrom) and node.module else [])
            for name in names:
                for directory in (ROOT / "tests", ROOT / "tools"):
                    candidate = directory / (name.replace(".", "/") + ".py")
                    if candidate.is_file(): pending.append(candidate)
    return found

def check_identity(row):
    require(identity(row["path"]) == row, "Changed artifact: " + row["path"])

class SealedLibrary:
    """Load one verified ELF copy through a fully sealed memfd."""
    def __init__(self, path, exports, *, hia):
        replay_audit.deny_subject_execution("library-load")
        self.path = Path(path).resolve(); self.raw = self.path.read_bytes()
        self.file_identity = identity(self.path); self.parsed = native.elf(self.raw)
        if hia: native.hia_ordinary_elf.validate(self.raw, self.parsed, list(exports))
        else: native.inspect_oracle_library(self.path, exports)
        self.fd = os.memfd_create("heptakernel-ucs2-sealed", os.MFD_ALLOW_SEALING | os.MFD_CLOEXEC)
        written = 0
        while written < len(self.raw): written += os.write(self.fd, self.raw[written:])
        self.seals = sum(getattr(fcntl, name) for name in SEAL_NAMES)
        fcntl.fcntl(self.fd, fcntl.F_ADD_SEALS, self.seals)
        self.sealed_path = "/proc/self/fd/" + str(self.fd)
        self.library = C.CDLL(self.sealed_path); self.functions = {}
        for name, specification in exports.items():
            function = getattr(self.library, name)
            if hia:
                function.argtypes = [typ for code in specification["parameters"]
                    for typ in ((C.c_void_p, C.c_uint64) if code in (6, 7) else (C.c_uint64,))]
                function.restype = C.c_uint64
            else: function.argtypes, function.restype = specification
            self.functions[name] = function
        first = next(iter(exports)); address = C.cast(self.functions[first], C.c_void_p).value
        self.text = self.parsed["sections"][".text"]["data"]
        self.address = address - self.parsed["symbols"][first]["value"] + self.parsed["sections"][".text"]["address"]
        self.binding = dict(file_bytes=len(self.raw), file_sha256=sha(self.raw),
                            text_bytes=len(self.text), text_sha256=sha(self.text), seals=self.seals)
        self.check()

    def check(self):
        require(self.path.read_bytes() == self.raw, "Original library changed")
        require(os.pread(self.fd, len(self.raw) + 1, 0) == self.raw, "Sealed library changed")
        require(fcntl.fcntl(self.fd, fcntl.F_GET_SEALS) == self.seals, "Library seals changed")
        require(C.string_at(self.address, len(self.text)) == self.text, "Loaded complete text changed")
        return dict(self.binding)

    def receipt(self):
        return dict(file=self.file_identity, sealed_path=self.sealed_path,
                    text_base=self.address, binding=self.check(), exports=list(self.functions))

    def close(self):
        self.check(); os.close(self.fd)

class Allocation:
    def __init__(self, raw, index, role, *, alignment=None, protected=False, readonly=False):
        self.raw = raw; self.length = len(raw); self.protected = protected; self.guard = None
        if protected:
            self.guard = GuardedView(raw, readonly=readonly, salt=0x91 + role, guard_end=True)
            self.base = self.guard.accessible_base; self.offset = self.guard.offset
            self.size = self.guard.accessible_size
        else:
            offset = 64 + (index * 3 + role * 5) % 16
            if alignment is not None: offset += (alignment - offset) % 2
            self.offset = offset
            initial = bytes([0x91 + role]) * offset + raw + bytes([0xB1 + role]) * 64
            self.storage = (C.c_ubyte * len(initial)).from_buffer_copy(initial)
            self.base = C.addressof(self.storage); self.size = len(initial)
        self.address = self.base + self.offset
        if alignment is not None: require(self.address % 2 == alignment, "C root alignment differs")
        self.initial = self.complete()

    def complete(self):
        if self.guard is not None:
            return self.guard.mapping[self.guard.prefix:self.guard.prefix + self.guard.accessible_size]
        return bytes(self.storage)

    def body(self): return self.complete()[self.offset:self.offset + self.length]

    def update(self, raw):
        require(len(raw) == self.length and not self.protected, "Invalid caller update")
        if raw: C.memmove(self.address, raw, len(raw))

    def description(self):
        return dict(base=self.base, body_address=self.address, offset=self.offset, length=self.length,
                    bytes=self.size, protected=self.protected,
                    readonly_mapping=bool(self.guard and self.guard.readonly),
                    exact_root_end_prot_none=self.protected)

    def close(self):
        if self.guard is not None: self.guard.close()

def readonly_entry(case): return case["export"] != CONVERT

class Buffers:
    def __init__(self, case, index, *, alias=False, c_reference=False, protected=False):
        self.case = case; self.alias = alias; self.c_reference = c_reference
        first, second = bytes.fromhex(case["first_hex"]), bytes.fromhex(case["second_hex"])
        self.root_count = 2 if case["export"] in (CONVERT, COMPARE) else 1
        first_offset, second_offset = case["first_offset"], case["second_offset"]
        actual_alias = alias and (not c_reference or first_offset % 2 == second_offset % 2)
        self.topology = ("shared_backend" if actual_alias else
                         "aligned_disjoint_projection" if alias and c_reference else "disjoint")
        if alias: require(case["export"] == COMPARE and first == second, "Readonly comparison alias required")
        self.unique = [Allocation(first, index, 0, alignment=first_offset % 2 if c_reference else None,
                                  protected=protected, readonly=True)]
        self.view_roots = [0]
        if self.root_count == 2:
            if actual_alias: self.view_roots.append(0)
            else:
                aligned = second_offset % 2 if c_reference and case["export"] == COMPARE else None
                self.unique.append(Allocation(second, index, 1, alignment=aligned, protected=protected,
                                              readonly=case["export"] == COMPARE))
                self.view_roots.append(1)
        self.view_offsets = [first_offset, second_offset][:self.root_count]
        self.view_lengths = [case["first_length"], case["second_length"]][:self.root_count]

    def roots(self): return [self.unique[i].body() for i in self.view_roots]

    def snapshots(self): return [root.complete().hex() for root in self.unique]

    def geometry(self):
        return dict(topology=self.topology, allocations=[root.description() for root in self.unique],
                    views=[dict(allocation=root, offset=offset, length=length,
                                address=self.unique[root].address + offset)
                           for root, offset, length in zip(self.view_roots, self.view_offsets, self.view_lengths, strict=True)])

    def update_case(self, case, updates):
        require(case["first_offset"] == case["second_offset"] == 0, "Reuse cases need whole roots")
        for role, root in zip(("first", "second")[:len(self.unique)], self.unique, strict=True):
            if role in updates: root.update(bytes.fromhex(updates[role]))
            require(root.body().hex() == case[role + "_hex"], "Persistent allocation state differs before call")
        self.case = case
        self.view_lengths = [case["first_length"], case["second_length"]][:self.root_count]

    def arguments(self):
        case = self.case; entry = case["export"]
        ptr = [self.unique[root].address + offset for root, offset in zip(self.view_roots, self.view_offsets, strict=True)]
        if self.c_reference:
            if entry == CONVERT: return [ptr[1], ptr[0], case["raw_maxlength"]]
            if entry == COMPARE: return [ptr[0], ptr[1], case["raw_count"]]
            return [ptr[0]] + ([case["raw_maxlength"]] if entry.endswith(("strnlen_v1", "strsize_v1")) else [])
        if entry == CONVERT:
            return [ptr[0], self.view_lengths[0], case["raw_maxlength"], ptr[1], self.view_lengths[1]]
        if entry == COMPARE:
            return [ptr[0], self.view_lengths[0], ptr[1], self.view_lengths[1], case["raw_count"]]
        return [ptr[0], self.view_lengths[0]] + ([case["raw_maxlength"]] if entry.endswith(("strnlen_v1", "strsize_v1")) else [])

    def close(self):
        for root in self.unique: root.close()

def c_signatures():
    return dict(ucs2_strnlen=([C.c_void_p, C.c_ulong], C.c_ulong),
                ucs2_strlen=([C.c_void_p], C.c_ulong),
                ucs2_strsize=([C.c_void_p, C.c_ulong], C.c_ulong),
                ucs2_utf8size=([C.c_void_p], C.c_ulong),
                ucs2_as_utf8=([C.c_void_p, C.c_void_p, C.c_ulong], C.c_ulong),
                ucs2_strncmp=([C.c_void_p, C.c_void_p, C.c_ulong], C.c_int))

def c_name(entry):
    require(entry.startswith("native_linux_") and entry.endswith("_v1"), "Unknown HIA entry")
    return entry[len("native_linux_"):-len("_v1")]

def verify_memory(row, case, expected, *, side, alias, index, protected=False):
    require(side in ("hia", "c"), "Known observation side required")
    c_reference = side == "c"
    entry = case["export"]; count = 2 if entry in (CONVERT, COMPARE) else 1
    shared = alias and (not c_reference or case["first_offset"] % 2 == case["second_offset"] % 2)
    topology = "shared_backend" if shared else "aligned_disjoint_projection" if alias and c_reference else "disjoint"
    geometry = row["geometry"]
    require(geometry["topology"] == topology, "Changed physical alias topology")
    allocations, views = geometry["allocations"], geometry["views"]
    require(len(allocations) == (1 if shared else count) and len(views) == count,
            "Wrong complete allocation inventory")
    require(len(row["before"]) == len(row["after"]) == len(allocations), "Missing allocation snapshot")
    before_bodies, after_bodies, spans = [], [], []
    for role, (allocation, before_hex, after_hex) in enumerate(zip(allocations, row["before"], row["after"], strict=True)):
        before, after = bytes.fromhex(before_hex), bytes.fromhex(after_hex)
        require(before.hex() == before_hex and after.hex() == after_hex, "Noncanonical complete snapshot")
        offset, length, size, base = (allocation[k] for k in ("offset", "length", "bytes", "base"))
        require(all(type(v) is int for v in (offset, length, size, base)) and
                0 < base < base + size < 1 << 64 and 64 <= offset <= offset + length <= size,
                "Allocation geometry escapes real backing extent")
        require(len(before) == len(after) == size and allocation["body_address"] == base + offset,
                "Incomplete backing allocation")
        require(all(base + size <= other or end <= base for other, end in spans), "Independent allocations overlap")
        spans.append((base, base + size))
        require(allocation["protected"] is protected and allocation["exact_root_end_prot_none"] is protected,
                "Wrong protection record")
        readonly = protected and (role == 0 or entry == COMPARE)
        require(allocation["readonly_mapping"] is readonly, "Wrong readonly mapping record")
        if protected:
            require(offset + length == size and size % 4096 == 0, "Protected root must end at guard page")
            require(before[:offset] == bytes([0x91 + role]) * offset, "Protected prefix differs")
        else:
            expected_offset = 64 + (index * 3 + role * 5) % 16
            aligned = case[("first" if role == 0 else "second") + "_offset"] % 2 if c_reference and (role == 0 or entry == COMPARE) else None
            if aligned is not None: expected_offset += (aligned - expected_offset) % 2
            require(offset == expected_offset and size == offset + length + 64, "Wrong complete guard geometry")
            require(before[:offset] == bytes([0x91 + role]) * offset and
                    before[offset + length:] == bytes([0xB1 + role]) * 64, "Initial canary differs")
        require(before[:offset] == after[:offset] and before[offset + length:] == after[offset + length:],
                "Native call changed an enclosing guard")
        before_bodies.append(before[offset:offset + length].hex())
        after_bodies.append(after[offset:offset + length].hex())
    ptr = []
    for role, view in enumerate(views):
        key = ("first", "second")[role]; root = 0 if shared else role
        require(view["allocation"] == root and view["offset"] == case[key + "_offset"] and
                view["length"] == case[key + "_length"], "Changed logical view metadata")
        allocation = allocations[root]
        require(0 <= view["offset"] <= allocation["length"] and
                view["address"] == allocation["body_address"] + view["offset"], "View pointer escapes backing root")
        require(before_bodies[root] == case[key + "_hex"] and after_bodies[root] == expected[key + "_after_hex"],
                "Complete native root differs from independent prediction")
        if c_reference and (role == 0 or entry == COMPARE): require(view["address"] % 2 == 0, "Unaligned original-C u16 pointer")
        ptr.append(view["address"])
    if c_reference:
        arguments = ([ptr[1], ptr[0], case["raw_maxlength"]] if entry == CONVERT else
                     [ptr[0], ptr[1], case["raw_count"]] if entry == COMPARE else
                     [ptr[0], case["raw_maxlength"]] if entry.endswith(("strnlen_v1", "strsize_v1")) else [ptr[0]])
    else:
        arguments = ([ptr[0], views[0]["length"], case["raw_maxlength"], ptr[1], views[1]["length"]] if entry == CONVERT else
                     [ptr[0], views[0]["length"], ptr[1], views[1]["length"], case["raw_count"]] if entry == COMPARE else
                     [ptr[0], views[0]["length"], case["raw_maxlength"]] if entry.endswith(("strnlen_v1", "strsize_v1")) else
                     [ptr[0], views[0]["length"]])
    require(row["arguments"] == arguments, "Saved ABI argument words differ")
    require(type(row["raw_return"]) is int and row["return"] == row["raw_return"] & MASK and
            row["return"] == expected["return_code"], "Native result differs")
    if c_reference and entry == COMPARE: require(row["raw_return"] in (-1, 0, 1), "Original comparison signum differs")
    else: require(row["raw_return"] == row["return"], "Unexpected signed return conversion")
    return spans
