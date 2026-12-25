#!/usr/bin/env python3
"""One frozen Onto20 SOURCE correctness suite; original performance remains BLOCKED."""
import argparse
import ast
import contextlib
import hashlib
import importlib
import io
import json
import os
from pathlib import Path
import stat
import sys
import time
import traceback
import unittest

FIELDS = ("bytes", "sha256", "git_blob", "mode")
LISTS = (("OBSERVATIONS", "corpus"), ("GOLDEN_OBSERVATIONS", "goldens"),
         ("PROPERTY_OBSERVATIONS", "properties"), ("MUTANT_OBSERVATIONS", "mutants"),
         ("PARSER_REFUSALS", "parser-refusals"), ("REFUSAL_OBSERVATIONS", "refusals"))
MODULE = "test_linux_bitmap_onto_v1"

def require(ok, message):
    if not ok:
        raise ValueError(message)

def identity(raw, mode):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest(),
            "mode": mode}

def stable(path):
    path = Path(path)
    before = path.lstat()
    require(path.is_absolute() and path.resolve() == path and
            stat.S_ISREG(before.st_mode) and before.st_nlink == 1, "canonical regular input: " + str(path))
    raw = path.read_bytes()
    after = path.lstat()
    fields = ("st_dev", "st_ino", "st_mode", "st_size", "st_mtime_ns", "st_ctime_ns")
    require(all(getattr(before, k) == getattr(after, k) for k in fields), "changed during read: " + str(path))
    return raw, identity(raw, stat.S_IMODE(before.st_mode))

def inside(path, root):
    return path == root or root in path.parents

def inventory(root):
    result = {}
    for path in sorted(root.rglob("*")):
        info = path.lstat()
        require(not stat.S_ISLNK(info.st_mode), "symlink in source tree")
        if stat.S_ISDIR(info.st_mode):
            continue
        require(stat.S_ISREG(info.st_mode), "special source-tree entry")
        _, result[path.relative_to(root).as_posix()] = stable(path)
    return result

def write_json(path, value):
    raw = (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()
    path.write_bytes(raw)
    path.chmod(0o644)
    return identity(raw, 0o644)

def onto_mathematics(entry, arena, words, exports):
    """Independent ascending live-bit arithmetic; no project parser/model/VM call."""
    require(entry in exports and type(arena) is bytes and type(words) is list and len(words) == 4,
            "known Onto entry and complete captured arena/four raw words")
    require(all(type(value) is int and 0 <= value < 1 << 64 for value in words),
            "exact unsigned64 carrier types")
    dst, orig, relative, raw_nbits = words
    nbits = raw_nbits & 0xffffffff
    def result(status, data, path, extent=None, visits=0):
        return {"return": status, "after_hex": bytes(data).hex(), "path": path,
                "nbits": nbits, "extent": extent, "visits": visits}
    def invalid(path):
        return result((1 << 64) - 22, arena, path)
    if len(arena) > 16384:
        return invalid("capture")
    if dst == orig:
        return result(0, arena, "exact-alias")
    if nbits == 0:
        return result(0, arena, "zero-count")
    if nbits > 32768:
        return invalid("count")
    width = 32 if entry == exports[0] else 64
    extent = ((nbits + width - 1) // width) * (width // 8)
    for offset, path in ((dst, "destination"), (orig, "original"), (relative, "relative")):
        if offset > len(arena) or extent > len(arena) - offset:
            return invalid(path)
    after = bytearray(arena)
    after[dst:dst + extent] = bytes(extent)
    ordinal = 0
    for position in range(nbits):
        if (after[relative + position // 8] >> (position % 8)) & 1:
            value = (after[orig + ordinal // 8] >> (ordinal % 8)) & 1
            if value:
                after[dst + position // 8] |= 1 << (position % 8)
            ordinal += 1
    return result(0, after, "onto", extent, ordinal)

def exact_equal(left, right):
    if type(left) is not type(right):
        return False
    if type(left) is dict:
        return set(left) == set(right) and all(exact_equal(left[k], right[k]) for k in left)
    if type(left) in (list, tuple):
        return len(left) == len(right) and all(exact_equal(a, b) for a, b in zip(left, right))
    return left == right

def source_block_shapes(source, canonical=False):
    """Count complete fixed source text; do not invoke the subject parser."""
    blocks, function, block = {}, None, None
    for line in source.splitlines()[2:]:
        if line.startswith("fn "):
            function = line.split("(", 1)[0][3:]
        elif line.startswith("block "):
            name, raw = line[6:-1].split("(", 1)
            block = {"instructions": 0, "internal_calls": 0, "loads": 0,
                     "stores": 0, "fills": 0,
                     "scalars": dict(field.split(":") for field in raw.split(",")
                                     if field and not field.endswith(":mutbuf"))}
            require(function + ":" + name not in blocks, "unique complete source block")
            blocks[function + ":" + name] = block
        elif line.startswith("  "):
            require(block is not None, "instruction in a declared source block")
            block["instructions"] += 1
            block["internal_calls"] += int(" = call(" in line)
            block["loads"] += int(" = buffer.load(" in line)
            block["stores"] += int(line.startswith("  _ = buffer.store("))
            block["fills"] += int(line.startswith("  _ = buffer.fill_range("))
    require(bool(blocks), "nonempty exact source text census")
    if canonical:
        require(len(blocks) == 36 and sum(row["instructions"] for row in blocks.values()) == 210,
                "complete canonical Onto source block census")
    return blocks

def source_variants(source_text, control_text, semantic_plan, exports):
    """Recover control sources from frozen inert text; never reparse or run a subject."""
    fields = ("bytes", "sha256", "git_blob")
    def source_id(text):
        full = identity(text.encode("utf-8"), 0o644)
        return {key: full[key] for key in fields}
    def edited(function, old, new):
        start = source_text.index("fn " + function + "(")
        stop = source_text.index("\nend", start) + 4
        body = source_text[start:stop]
        require(body.count(old) == 1, "one exact control edit inside its whole function")
        return source_text[:start] + body.replace(old, new, 1) + source_text[stop:]
    canonical = source_id(source_text)
    variants = {("canonical", canonical["git_blob"]):
                {"identity": canonical, "kind": "canonical", "blocks": source_block_shapes(source_text, True)}}
    semantic_order, primitive_order = [], []
    require(semantic_plan["count"] == len(semantic_plan["rows"]) == 32, "32 semantic witness rows")
    for item in semantic_plan["rows"]:
        changed = edited(item["function"], item["old"], item["new"])
        actual = source_id(changed)
        require(actual == {key: item["mutated_source_identity"][key] for key in fields} and
                actual != canonical, "complete actual semantic-mutant source identity")
        key = ("semantic-mutant", actual["git_blob"])
        value = {"identity": actual, "kind": "semantic-mutant", "blocks": source_block_shapes(changed)}
        require(key not in variants or exact_equal(variants[key], value),
                "repeated whole source identity retains the identical complete shape")
        variants[key] = value
        semantic_order.append((item["entry"], item["id"], actual["git_blob"]))
    tree = ast.parse(control_text)
    classes = [node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == "OntoControls"]
    require(len(classes) == 1, "one complete original Onto control class")
    methods = [node for node in classes[0].body if isinstance(node, ast.FunctionDef) and
               node.name == "test_15_primitive_width_fill_and_ordered_observer"]
    require(len(methods) == 1, "one original primitive-conformance method")
    def literal_assignment(name):
        nodes = [node.value for node in methods[0].body if isinstance(node, ast.Assign) and
                 len(node.targets) == 1 and isinstance(node.targets[0], ast.Name) and node.targets[0].id == name]
        require(len(nodes) == 1, "one inert original primitive list: " + name)
        return ast.literal_eval(nodes[0])
    operations, fills = literal_assignment("operations"), literal_assignment("fills")
    require(len(operations) == 12 and len(fills) == 5, "complete original primitive source lists")
    start = source_text.index("block generic(", source_text.index("fn onto_deposit_byte("))
    stop = source_text.index("\nend", start)
    header = source_text[start:source_text.index("\n", start) + 1]
    old = source_text[start:stop]
    for label, lines, expected_byte in operations:
        replacement = header + "\n".join("  " + line for line in lines) + (
            '\n  result:u64 = int.cast(v) {"mode":"wrap"}\n  ret(result)')
        changed = edited("onto_deposit_byte", old, replacement)
        actual = source_id(changed)
        key = ("primitive-conformance", actual["git_blob"])
        require(actual != canonical and key not in variants, "unique complete primitive source")
        variants[key] = {"identity": actual, "kind": "primitive-conformance",
                         "blocks": source_block_shapes(changed), "primitive_label": label,
                         "expected_byte": expected_byte, "primitive_kind": "deposit"}
        primitive_order.extend((entry, label, actual["git_blob"]) for entry in exports)
    start = source_text.index("block start(", source_text.index("fn onto_zero_bytes("))
    stop = source_text.index("\nend", start)
    header = source_text[start:source_text.index("\n", start) + 1]
    old = source_text[start:stop]
    for label, lines, error in fills:
        replacement = header + "\n".join("  " + line for line in lines) + (
            '\n  result:u64 = const() {"value":0}\n  ret(result)')
        changed = edited("onto_zero_bytes", old, replacement)
        actual = source_id(changed)
        if error is None:
            key = ("primitive-conformance", actual["git_blob"])
            require(actual != canonical and key not in variants, "unique complete successful fill source")
            variants[key] = {"identity": actual, "kind": "primitive-conformance",
                             "blocks": source_block_shapes(changed),
                             "primitive_label": label, "primitive_kind": "fill"}
            primitive_order.extend((entry, label, actual["git_blob"]) for entry in exports)
    require(len(semantic_order) == 32 and len(primitive_order) == 28,
            "all semantic and paired primitive return witnesses without deduplication")
    return variants, primitive_order, semantic_order

def inspect_observation(row, exports, variants, check_semantics=True):
    require(type(check_semantics) is bool and type(row) is dict and set(row) ==
            {"label", "entry", "alignment", "raw_words", "before", "after",
             "guarded_before", "guarded_after", "expected", "result", "validation", "source_variant"}, "complete original observation fields")
    require(type(row["label"]) is str and bool(row["label"]) and row["entry"] in exports and
            type(row["entry"]) is str, "exact label and entry")
    alignment, words = row["alignment"], row["raw_words"]
    require(type(alignment) is int and 0 <= alignment < 8 and type(words) is list and len(words) == 4 and
            all(type(x) is int and 0 <= x < 1 << 64 for x in words), "exact alignment and four raw-u64 carriers")
    def complete_hex(value):
        require(type(value) is str, "exact complete hex text")
        result = bytes.fromhex(value)
        require(result.hex() == value, "canonical lowercase full hex")
        return result
    before, after = complete_hex(row["before"]), complete_hex(row["after"])
    prefix, suffix = b"\xd3" * (32 + alignment), b"\x6b" * 32
    require(len(before) == len(after) and complete_hex(row["guarded_before"]) == prefix + before + suffix and
            complete_hex(row["guarded_after"]) == prefix + after + suffix, "both full guard states and complete arena")
    expected = onto_mathematics(row["entry"], before, words, exports)
    require(exact_equal(row["expected"], expected), "independent complete Onto mathematical record")
    variant = row["source_variant"]
    require(type(variant) is dict and set(variant) == {"kind", "identity"} and
            type(variant["kind"]) is str and variant["kind"] in
            ("canonical", "semantic-mutant", "primitive-conformance"), "exact source variant")
    source_id = variant["identity"]
    require(type(source_id) is dict and set(source_id) == {"bytes", "sha256", "git_blob"} and
            type(source_id["bytes"]) is int and 0 < source_id["bytes"] <= 65536 and
            type(source_id["sha256"]) is str and type(source_id["git_blob"]) is str,
            "complete typed source identity")
    key = (variant["kind"], source_id["git_blob"])
    require(key in variants and exact_equal(source_id, variants[key]["identity"]),
            "whole original canonical or control source bytes")
    require(check_semantics == (variant["kind"] == "canonical"), "explicit source semantic mode")
    variant_spec = variants[key]
    blocks = variant_spec["blocks"]
    result = row["result"]
    fields = {"return", "instructions", "blocks", "loads", "stores", "memory_events",
              "block_visits", "active_frames_max", "validation_profile", "instruction_fuel", "block_fuel"}
    require(type(result) is dict and set(result) in (fields, fields | {"block_states"}) and
            type(result["return"]) is int and 0 <= result["return"] < 1 << 64, "complete typed interpreter result")
    validation = row["validation"]
    require(type(validation) is dict and set(validation) == {"profile", "instruction_fuel", "block_fuel"} and
            validation["profile"] == "onto-source-correctness-v1" and type(validation["profile"]) is str,
            "each returned observation explicitly selects the correctness profile")
    for key, maximum in (("instruction_fuel", 524288), ("block_fuel", 65536)):
        require(type(validation[key]) is int and 0 < validation[key] <= maximum and
                type(result[key]) is int and result[key] == validation[key], "exact requested and actual profile fuel")
    require(type(result["validation_profile"]) is str and result["validation_profile"] == validation["profile"],
            "actual profile name equals the original explicit request")
    for key, bound in (("instructions", validation["instruction_fuel"]),
                       ("blocks", validation["block_fuel"]), ("active_frames_max", 4)):
        require(type(result[key]) is int and 0 < result[key] <= bound, "exact bounded result counter " + key)
    visits = result["block_visits"]
    require(type(visits) is dict and all(type(k) is str and k in blocks and type(v) is int and v > 0
                                       for k, v in visits.items()), "complete known block visits")
    require(sum(visits.values()) == result["blocks"] and
            sum(blocks[k]["instructions"] * v for k, v in visits.items()) == result["instructions"],
            "all transitive instruction/block counts from exact source")
    for key in ("loads", "stores", "memory_events"):
        require(type(result[key]) is list, "original event list " + key)
    replay, loads, stores = bytearray(before), [], []
    for event in result["memory_events"]:
        require(type(event) is tuple and len(event) == 3, "original ordered memory event tuple")
        kind, offset, value = event
        require(type(kind) is str and kind in ("load", "store") and type(offset) is int and
                0 <= offset < len(replay) and type(value) is int and 0 <= value <= 255,
                "exact bounded memory event")
        if kind == "load":
            require(replay[offset] == value, "live load observes every preceding write")
            loads.append((offset, value))
        else:
            replay[offset] = value
            stores.append((offset, value))
    require(bytes(replay) == after and exact_equal(stores, result["stores"]),
            "complete ordered stores and whole output arena")
    attributed = []
    known_functions = {key.split(":", 1)[0] for key in blocks}
    for item in result["loads"]:
        require(type(item) is tuple and len(item) == 3 and type(item[0]) is str and
                item[0] in known_functions and type(item[1]) is int and type(item[2]) is int,
                "complete original attributed load")
        attributed.append((item[1], item[2]))
    require(exact_equal(attributed, loads), "all loads retain order, offsets and exact byte values")
    expected_owners, actual_owners = {}, {}
    for block_key, count in visits.items():
        owner = block_key.split(":", 1)[0]
        if blocks[block_key]["loads"]:
            expected_owners[owner] = expected_owners.get(owner, 0) + count * blocks[block_key]["loads"]
    for owner, _, _ in result["loads"]:
        actual_owners[owner] = actual_owners.get(owner, 0) + 1
    require(exact_equal(actual_owners, expected_owners), "load owners and counts from complete actual variant blocks")
    ordinary_stores = sum(blocks[k]["stores"] * value for k, value in visits.items())
    fill_instructions = sum(blocks[k]["fills"] * value for k, value in visits.items())
    require(len(stores) >= ordinary_stores and (fill_instructions > 0 or len(stores) == ordinary_stores),
            "all ordinary stores; fills explicitly retain their byte expansion")
    if "block_states" in result:
        states = result["block_states"]
        require(type(states) is list and len(states) == result["blocks"], "complete scalar trace length")
        limits = {"u64": (1 << 64) - 1, "usize": (1 << 64) - 1, "u8": 255, "bool": 1}
        for state in states:
            require(type(state) is dict and set(state) == {"block", "scalars"} and
                    type(state["block"]) is str and state["block"] in blocks and type(state["scalars"]) is dict,
                    "exact known traced block and scalars")
            types = blocks[state["block"]]["scalars"]
            require(set(state["scalars"]) == set(types) and
                    all(type(value) is int and 0 <= value <= limits[types[name]]
                        for name, value in state["scalars"].items()), "all exact scalar trace parameters")
    if check_semantics:
        require(result["return"] == expected["return"] and row["after"] == expected["after_hex"],
                "independent complete output value/root")
        if expected["return"] != 0:
            require(after == before and not stores and not loads,
                    "whole-root refusal before every memory access")
        elif expected["extent"] is None:
            require(after == before and not result["memory_events"], "exact-alias/zero no access")
        else:
            dst, _, _, _ = words
            end = dst + expected["extent"]
            require(after[:dst] == before[:dst] and after[end:] == before[end:], "outside destination retained")
            require(fill_instructions == 1 and len(stores) == expected["extent"] + ordinary_stores,
                    "one complete canonical fill and every ordinary scalar store")
            require(all(dst <= offset < end for offset, _ in stores), "all stores inside admitted destination")
            clear = [("store", offset, 0) for offset in range(dst, end)]
            require(exact_equal(result["memory_events"][:len(clear)], clear),
                    "full padded destination clear precedes the first live read")
    elif variant["kind"] == "semantic-mutant":
        require((result["return"], row["after"]) != (expected["return"], expected["after_hex"]),
                "semantic mutant normally returns a distinct complete result")
    else:
        require(row["label"] == variant_spec["primitive_label"] and row["alignment"] == 0,
                "original ordered primitive label and alignment")
        width = 32 if row["entry"] == exports[0] else 64
        unit = width // 8
        if variant_spec["primitive_kind"] == "deposit":
            original = bytearray(32)
            original[0], original[8] = 165, 1
            require(before == bytes(original) and words == [16, 0, 8, 8], "whole original primitive-deposit input")
            original[16] = variant_spec["expected_byte"]
            require(result["return"] == 0 and after == bytes(original),
                    "independent primitive-width output byte and all surrounding bytes")
            require(fill_instructions == 1 and len(stores) == unit + ordinary_stores,
                    "primitive deposit retains full padded fill")
        else:
            original = bytearray([90]) * 32
            original[8:16] = bytes(8)
            require(before == bytes(original) and words == [16, 0, 8, 1], "whole original fill-control input")
            if row["label"] == "fill-value":
                original[16:16 + unit] = bytes([255]) * unit
                require(exact_equal(stores, [(16 + i, 255) for i in range(unit)]),
                        "full nonzero fill expansion")
            else:
                require(row["label"] == "empty-at-end" and not stores, "zero-length endpoint fill has no store")
            require(result["return"] == 0 and after == bytes(original), "complete primitive-fill output")
    return {"instructions": result["instructions"], "blocks": result["blocks"],
            "loads": len(loads), "stores": len(stores), "memory_events": len(result["memory_events"]),
            "internal_calls": sum(blocks[k]["internal_calls"] * value for k, value in visits.items()),
            "captured_bytes": len(before), "admitted": expected["return"] == 0}

def inspect_refusals(refusals, properties, exports, control_text):
    counter_keys = {"parses", "calls", "returns", "instructions", "blocks", "internal_calls", "loads", "stores"}
    expected_kinds = {"original-performance-remains-blocked": 2, "instruction-fuel": 2,
                      "block-fuel": 2, "checked-shift": 4, "checked-fill": 6,
                      "argument-domain": 72, "root-domain": 12, "validation-profile": 26, "observer": 70}
    require(type(refusals) is list and all(type(row) is dict and type(row.get("entry")) is str and
            row["entry"] in exports and row.get("kind") in expected_kinds for row in refusals),
            "all exact original refusal families")
    require({kind: sum(row["kind"] == kind for row in refusals) for kind in expected_kinds} == expected_kinds,
            "complete196 original refusal rows")
    exceptional = [row for row in refusals if "counter_delta" in row]
    expected_order = [(entry, kind, None) for kind in
                      ("original-performance-remains-blocked", "instruction-fuel", "block-fuel") for entry in exports]
    expected_order += [(entry, "checked-shift", typ) for entry in exports for typ in ("u64", "u8")]
    expected_order += [(entry, "checked-fill", label) for label in
                       ("empty-past-end", "full-count-overflow", "wide-offset") for entry in exports]
    require([(row["entry"], row["kind"], row.get("type", row.get("label"))) for row in exceptional] ==
            expected_order, "all16 original controlled exceptions in their actual order")
    maximum_before = bytearray(12288)
    maximum_before[:4096] = bytes([165]) * 4096
    maximum_before[4096:8192] = bytes(63 if j > 0 and j % 7 == 0 else 127 for j in range(4096))
    maximum_before[8192:] = bytes([90]) * 4096
    fill_before = bytearray([90]) * 32
    fill_before[8:16] = bytes(8)
    for row in exceptional:
        kind = row["kind"]
        fields = {"kind", "entry", "before", "after", "counter_delta"}
        if kind == "original-performance-remains-blocked":
            fields |= {"profile"}
        elif kind in ("instruction-fuel", "block-fuel"):
            fields |= {"exact", "one_short"}
        elif kind == "checked-shift":
            fields |= {"type"}
        else:
            fields |= {"label"}
        require(set(row) == fields and type(row["before"]) is str and type(row["after"]) is str,
                "complete actual exception fields; no fabricated failed context or event trace")
        before, after = bytes.fromhex(row["before"]), bytes.fromhex(row["after"])
        require(before.hex() == row["before"] and after.hex() == row["after"] and len(before) == len(after),
                "whole canonical failure arena states")
        delta = row["counter_delta"]
        require(type(delta) is dict and set(delta) == counter_keys and
                all(type(value) is int and value >= 0 for value in delta.values()) and
                delta["parses"] == delta["returns"] == 0 and delta["calls"] == 1 and
                delta["instructions"] > 0 and delta["blocks"] > 0,
                "actual full counter deltas, one call and no normal return")
        if kind == "original-performance-remains-blocked":
            require(type(row["profile"]) is str and row["profile"] == "original-performance" and
                    before == bytes(maximum_before) and after[:8192] == before[:8192] and
                    after != before, "original-performance failure retains actual partial destination writes")
            require(delta["instructions"] <= 65537 and delta["blocks"] <= 8193 and
                    (delta["instructions"] == 65537 or delta["blocks"] == 8193),
                    "failure at an unchanged original transitive fuel boundary")
        else:
            require(before == after and delta["loads"] == delta["stores"] == 0,
                    "these exact nonreturn controls fail before a memory access")
            if kind in ("instruction-fuel", "block-fuel"):
                source_label, counter = (("fuel-original", "instructions") if kind == "instruction-fuel"
                                         else ("blocks-original", "blocks"))
                measured = [r for r in properties if r["entry"] == row["entry"] and r["label"] == source_label]
                require(len(measured) == 1 and type(row["exact"]) is int and type(row["one_short"]) is int and
                        row["exact"] == measured[0]["result"][counter] and row["one_short"] == row["exact"] - 1 and
                        delta[counter] == row["exact"] and before == bytes([165]) * 16,
                        "exact and one-short original transitive boundary")
            elif kind == "checked-shift":
                require(row["type"] in ("u64", "u8") and type(row["type"]) is str and
                        before == bytes([255]) * 32, "exact width-specific checked shift")
            else:
                require(row["label"] in ("empty-past-end", "full-count-overflow", "wide-offset") and
                        before == bytes(fill_before), "complete checked fill refusal before every store")
    expected_types = (("bool", "True"), ("bool", "False"), ("NoneType", "None"), ("float", "1.0"),
                      ("int", "-1"), ("int", "18446744073709551616"), ("str", "'1'"), ("list", "[]"), ("dict", "{}"))
    profile_options = ({"profile": True}, {"profile": "correctness"}, {"profile": None},
                       {"fuel": 65537}, {"block_fuel": 8193},
                       {"profile": "onto-source-correctness-v1", "fuel": 524289},
                       {"profile": "onto-source-correctness-v1", "block_fuel": 65537},
                       {"profile": "onto-source-correctness-v1", "fuel": True},
                       {"profile": "onto-source-correctness-v1", "block_fuel": False},
                       {"profile": "onto-source-correctness-v1", "fuel": 1.0},
                       {"profile": "onto-source-correctness-v1", "block_fuel": 1.0},
                       {"profile": "onto-source-correctness-v1", "fuel": 0},
                       {"profile": "onto-source-correctness-v1", "block_fuel": -1})
    tree = ast.parse(control_text)
    cls = [n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == "OntoControls"][0]
    method = [n for n in cls.body if isinstance(n, ast.FunctionDef) and
              n.name == "test_19_strict_complete_observer_negatives"][0]
    change_nodes = [n.value for n in ast.walk(method) if isinstance(n, ast.Assign) and
                    len(n.targets) == 1 and isinstance(n.targets[0], ast.Name) and n.targets[0].id == "changes"]
    require(len(change_nodes) == 1 and isinstance(change_nodes[0], ast.Tuple), "complete inert observer mutation plan")
    observer_labels = [ast.literal_eval(item.elts[0]) for item in change_nodes[0].elts]
    require(len(observer_labels) == 35 and len(set(observer_labels)) == 35, "35 exact observer negatives")
    for row in refusals:
        kind = row["kind"]
        if kind == "argument-domain":
            require(set(row) == {"kind", "entry", "slot", "type", "repr", "before", "after"} and
                    type(row["slot"]) is int and 1 <= row["slot"] <= 4 and
                    type(row["type"]) is str and type(row["repr"]) is str and
                    row["before"] == row["after"] == "00" * 32, "complete scalar refusal")
        elif kind == "root-domain":
            require(set(row) == {"kind", "entry", "type"} and type(row["type"]) is str, "complete root refusal")
        elif kind == "validation-profile":
            require(set(row) == {"kind", "entry", "options_repr"} and type(row["options_repr"]) is str,
                    "complete profile-domain refusal")
        elif kind == "observer":
            require(set(row) == {"kind", "entry", "label"} and type(row["label"]) is str,
                    "complete original strict observer refusal")
    for entry in exports:
        scalar_rows = [r for r in refusals if r["kind"] == "argument-domain" and r["entry"] == entry]
        require([(r["slot"], r["type"], r["repr"]) for r in scalar_rows] ==
                [(slot, kind, value) for kind, value in expected_types for slot in range(1, 5)],
                "all exact scalar-domain values and carrier positions")
        require([r["type"] for r in refusals if r["kind"] == "root-domain" and r["entry"] == entry] ==
                ["NoneType", "list", "str", "int", "memoryview", "memoryview"], "six original root-domain types")
        require([r["options_repr"] for r in refusals if r["kind"] == "validation-profile" and r["entry"] == entry] ==
                [repr(options) for options in profile_options], "all13 original profile-domain inputs")
        require([r["label"] for r in refusals if r["kind"] == "observer" and r["entry"] == entry] ==
                observer_labels, "all35 original observer negatives")
    return exceptional, counter_keys, expected_kinds

def inspect_lists(module, selection, root, observations):
    actual_counts = {stem: observations[name]["rows"] for name, stem in LISTS}
    require(actual_counts == selection["planned_observation_counts"] ==
            {"corpus": 3984, "goldens": 1024, "properties": 118, "mutants": 60,
             "parser-refusals": 33, "refusals": 196}, "six complete actual list counts")
    exports = tuple(selection["export_order"])
    require(tuple(module.vm.EXPORTS) == exports and len(exports) == 2, "two exact original exports")
    require(module.vm.PERFORMANCE_PROFILE == "original-performance" and
            module.vm.CORRECTNESS_PROFILE == "onto-source-correctness-v1" and
            exact_equal(module.vm.VALIDATION_PROFILES,
                        {"original-performance": (65536, 8192), "onto-source-correctness-v1": (524288, 65536)}),
            "actual isolated explicit and unchanged default profiles")
    paths, fixture = selection["paths"], root / selection["paths"]["fixture"]
    source_text = stable(root / paths["hia"])[0].decode("utf-8")
    control_text = stable(root / paths["controls"])[0].decode("utf-8")
    mutants = json.loads(stable(fixture / "semantic-mutants.json")[0])
    variants, primitive_order, semantic_order = source_variants(source_text, control_text, mutants, exports)
    totals = {"instructions": 0, "blocks": 0, "loads": 0, "stores": 0, "memory_events": 0,
              "internal_calls": 0, "captured_bytes": 0, "admitted": 0, "refused": 0, "rows": 0}
    per_entry = {entry: 0 for entry in exports}
    variant_counts = {"canonical": 0, "semantic-mutant": 0, "primitive-conformance": 0}
    for list_name in ("OBSERVATIONS", "GOLDEN_OBSERVATIONS", "PROPERTY_OBSERVATIONS", "MUTANT_OBSERVATIONS"):
        for row in getattr(module, list_name):
            measured = inspect_observation(row, exports, variants, list_name != "MUTANT_OBSERVATIONS")
            for key in ("instructions", "blocks", "loads", "stores", "memory_events", "internal_calls", "captured_bytes"):
                totals[key] += measured[key]
            totals["admitted" if measured["admitted"] else "refused"] += 1
            totals["rows"] += 1
            variant_counts[row["source_variant"]["kind"]] += 1
            if list_name == "OBSERVATIONS":
                per_entry[row["entry"]] += 1
    require(totals["rows"] == 5186 and set(per_entry.values()) == {1992} and
            variant_counts == {"canonical": 5126, "semantic-mutant": 32, "primitive-conformance": 28},
            "all normal returns, including both control classes without deduplication")
    for ordinal, row in enumerate(module.OBSERVATIONS):
        require(row["label"].startswith(str(ordinal).zfill(6) + "/"),
                "original ordered corpus ordinal and label")
    literals = json.loads(stable(fixture / "literal-goldens.json")[0])
    require(len(literals["rows"]) == 128 and literals["tuple_count"] == 64 and
            len(module.GOLDEN_OBSERVATIONS) == 1024, "complete original golden tuples at all8 offsets")
    for ordinal, observed in enumerate(module.GOLDEN_OBSERVATIONS):
        original = literals["rows"][ordinal // 8]
        words = [int(original[k]) for k in ("dst", "orig", "relative", "raw_nbits")]
        serialized = {**observed["expected"], "return": str(observed["expected"]["return"]),
                      "nbits": str(observed["expected"]["nbits"])}
        require(observed["label"] == original["label"] and observed["entry"] == original["entry"] and
                observed["alignment"] == ordinal % 8 and observed["before"] == original["arena_hex"] and
                exact_equal(observed["raw_words"], words) and exact_equal(serialized, original["expected"]) and
                observed["result"]["return"] == int(original["expected"]["return"]) and
                observed["after"] == original["expected"]["after_hex"],
                "each original literal, full raw carriers and whole mathematical result")
    mutant_rows = module.MUTANT_OBSERVATIONS
    require([(r["entry"], r["label"], r["source_variant"]["identity"]["git_blob"]) for r in mutant_rows] ==
            primitive_order + semantic_order and
            [r["source_variant"]["kind"] for r in mutant_rows] ==
            ["primitive-conformance"] * 28 + ["semantic-mutant"] * 32,
            "all60 returned control witnesses in exact original method order")
    for original, observed in zip(mutants["rows"], mutant_rows[28:]):
        words = [int(original["input"][k]) for k in ("dst", "orig", "relative", "raw_nbits")]
        serialized = {**observed["expected"], "return": str(observed["expected"]["return"]),
                      "nbits": str(observed["expected"]["nbits"])}
        require(observed["label"] == original["id"] and observed["entry"] == original["entry"] and
                observed["before"] == original["input"]["arena_hex"] and
                exact_equal(observed["raw_words"], words) and observed["alignment"] == 0 and
                exact_equal(serialized, original["expected_original"]),
                "original complete semantic-mutant witness and canonical expectation")
    parser_plan = json.loads(stable(fixture / "parser-refusals.json")[0])
    parser_rows = module.PARSER_REFUSALS
    require(parser_plan["count"] == len(parser_rows) == 33, "all33 original parser refusals")
    for original, observed in zip(parser_plan["rows"], parser_rows):
        require(type(observed) is dict and set(observed) == {"id", "kind", "mutant_identity"} and
                observed["id"] == original["id"] and observed["kind"] == original["kind"],
                "complete ordered parser-refusal identifiers")
        if original["kind"] == "empty":
            changed = ""
        elif original["kind"] == "strip-final-LF":
            changed = source_text[:-1]
        elif original["kind"] == "oversized-source":
            changed = source_text + " " * 65536 + "\n"
        elif original["kind"] == "too-many-lines":
            changed = source_text + "\n" * 1025
        elif original["kind"] == "missing-final-end":
            changed = source_text[:-4]
        else:
            require(original["kind"] == "spans", "exact declared parser transformation kind")
            changed = source_text
            for edit in original["edits"]:
                at = edit["position"]
                require(type(at) is int and at >= 0 and changed[at:at + len(edit["old"])] == edit["old"],
                        "complete exact parser edit before-image")
                changed = changed[:at] + edit["new"] + changed[at + len(edit["old"]):]
        changed_id = identity(changed.encode("utf-8"), 0o644)
        require(changed_id == original["mutated_source_identity"] and
                exact_equal(observed["mutant_identity"], {k: changed_id[k] for k in ("bytes", "sha256", "git_blob")}),
                "complete original parser mutant bytes and recorded identity")
    exceptional, counter_keys, refusal_counts = inspect_refusals(
        module.REFUSAL_OBSERVATIONS, module.PROPERTY_OBSERVATIONS, exports, control_text)
    counters = dict(module.vm.COUNTERS)
    require(set(counters) == counter_keys and all(type(v) is int and v >= 0 for v in counters.values()),
            "all original unmodified interpreter counters")
    require({key: counters[key] for key in selection["planned_counter_subset"]} ==
            selection["planned_counter_subset"] == {"parses": 87, "calls": 5202, "returns": 5186},
            "actual attempts, returns and parse census")
    exceptional_totals = {key: sum(row["counter_delta"][key] for row in exceptional) for key in sorted(counter_keys)}
    for key in ("instructions", "blocks", "loads", "stores", "internal_calls"):
        require(counters[key] == totals[key] + exceptional_totals[key],
                "all original returned and exceptional counters: " + key)
    require(counters["returns"] == totals["rows"] and counters["calls"] - counters["returns"] == len(exceptional) == 16,
            "complete actual call accounting without padding or retries")
    require(all(type(module.vm.INSTRUCTION_FUEL[entry]) is int and module.vm.INSTRUCTION_FUEL[entry] == 65536 and
                type(module.vm.BLOCK_FUEL[entry]) is int and module.vm.BLOCK_FUEL[entry] == 8192 for entry in exports),
            "original default fuel remains unchanged and not performance-qualified")
    abi = json.loads(stable(root / paths["abi"])[0])
    require(abi["source_correctness_profile"] == selection["explicit_source_correctness_profile"] and
            abi["original_performance_contract"] == selection["original_performance_contract"] and
            abi["original_performance_contract"]["state"] == "BLOCKED", "exact separate profile contracts")
    return {"actual_observation_counts": actual_counts,
            "ordinary_existing_rows_inspected": totals["rows"],
            "ordinary_observation_totals": totals, "corpus_per_entry": per_entry,
            "literal_facts": 128, "literal_input_tuples": 64, "literal_aligned_observations": 1024,
            "semantic_mutants": 32, "primitive_conformance_returns": 28, "parser_refusals": 33,
            "returned_source_variant_counts": variant_counts,
            "distinct_returned_source_variants": len(variants), "actual_refusal_counts": refusal_counts,
            "vm_counters": counters, "vm_calls_minus_returns": 16,
            "controlled_nonreturns": [[row["entry"], row["kind"]] for row in exceptional],
            "exceptional_counter_totals": exceptional_totals,
            "source_correctness_profile": abi["source_correctness_profile"],
            "original_performance_contract": abi["original_performance_contract"],
            "actual_validation_profiles": dict(module.vm.VALIDATION_PROFILES),
            "failed_contexts_reconstructed": 0,
            "counter_scope": "Existing complete original return records and original exception deltas. Independent live-bit inspection, AST literals and source-text counts do not invoke a project model, parser, VM or subject again."}

class Audit:
    def __init__(self, root, output, declared, modules):
        self.root, self.output = root, output
        self.declared, self.modules = set(declared), set(modules)
        self.phase = "snapshot"
        self.reads = {}
        self.forbidden = []
        self.python_exec_events = 0
        self.stdlib_imports = set()
        self.fd_reads = []
        self.stdlib_roots = tuple(Path(p).resolve() for p in
                                  (sys.base_prefix, sys.base_exec_prefix, "/usr/lib", "/usr/local/lib"))
        self.enabled = True

    def reject(self, event, args, reason):
        self.forbidden.append({"phase": self.phase, "event": event,
                               "arguments": repr(args), "reason": reason})
        raise PermissionError(reason)

    def __call__(self, event, args):
        if not self.enabled:
            return
        if (event in ("subprocess.Popen", "os.system", "os.fork", "os.forkpty",
                      "os.posix_spawn", "os.posix_spawnp", "pty.spawn") or
                event.startswith(("os.exec", "os.spawn", "ctypes.", "socket."))):
            self.reject(event, args, "source-only execution boundary")
        if event == "exec":
            self.python_exec_events += 1
        if event == "import":
            name = args[0]
            top = name.split(".", 1)[0]
            if name not in self.modules and top not in sys.stdlib_module_names and top not in sys.builtin_module_names:
                self.reject(event, args, "undeclared Python module")
            if name not in self.modules:
                self.stdlib_imports.add(name)
        if event == "open":
            value, mode, flags = args
            if isinstance(value, int):
                self.fd_reads.append({"phase": self.phase, "fd": value, "mode": mode, "flags": flags})
                if value not in (0, 1, 2):
                    self.reject(event, args, "unexpected descriptor open")
                return
            if not isinstance(value, (str, bytes, os.PathLike)):
                self.reject(event, args, "unrecognized path carrier")
            path = Path(os.fsdecode(value))
            if not path.is_absolute():
                path = Path.cwd() / path
            path = path.resolve()
            writes = bool((flags or 0) & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND))
            writes = writes or (isinstance(mode, str) and any(c in mode for c in "wax+"))
            if inside(path, self.output):
                return
            if inside(path, self.root):
                relative = path.relative_to(self.root).as_posix()
                if writes or relative not in self.declared:
                    self.reject(event, args, "source mutation or undeclared source read")
                self.reads.setdefault(self.phase, set()).add(relative)
                return
            if not writes and any(inside(path, allowed) for allowed in self.stdlib_roots):
                return
            self.reject(event, args, "file access outside source/stdlib/fresh output")
        if event in ("os.remove", "os.rmdir", "os.rename", "os.mkdir", "os.chmod", "os.link", "os.symlink", "os.truncate"):
            values = args[:2] if event in ("os.rename", "os.link", "os.symlink") else args[:1]
            for value in values:
                if isinstance(value, (str, bytes, os.PathLike)):
                    path = Path(os.fsdecode(value))
                    if not path.is_absolute():
                        path = Path.cwd() / path
                    if not inside(path.resolve(), self.output):
                        self.reject(event, args, "filesystem mutation outside fresh output")

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--selection", required=True, type=Path)
    parser.add_argument("--selection-sha256", required=True)
    parser.add_argument("--inputs", required=True, type=Path)
    parser.add_argument("--inputs-sha256", required=True)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    require(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode,
            "required -I -S -B process")
    selection_raw, selection_identity = stable(args.selection)
    require(selection_identity["sha256"] == args.selection_sha256, "exact selection")
    selection = json.loads(selection_raw)
    inputs_raw, inputs_identity = stable(args.inputs)
    require(inputs_identity["sha256"] == args.inputs_sha256, "exact measured input manifest")
    inputs = json.loads(inputs_raw)
    expected = {row["path"]: {key: row[key] for key in FIELDS} for row in selection["files"]}
    require(selection["schema"] == "heptakernel.bitmap-onto-source-selection.v1" and
            inputs["schema"] == "heptakernel.linux-bitmap-onto-v1-source-inputs.v1" and
            len(expected) == len(selection["files"]) == 78, "exact original declarations and schemas")
    require(inputs["files"] == expected and inputs["root"] == selection["root"],
            "prepared declaration equals selection")
    root, base, output = Path(selection["root"]), Path(selection["base"]), args.output
    require(base.is_absolute() and base.resolve() == base and
            base.name == "linux-bitmap-onto-v1-source-r1" and
            root == base / "HeptaKernel" and root.resolve() == root and root.is_dir(),
            "canonical fixed source root")
    require(output == base / "source-controls-r1" and output.resolve() == output and
            not inside(output, root) and not inside(root, output) and not output.exists(),
            "fresh separate exact source output")
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    suite_output = output / "suite"
    suite_output.mkdir(mode=0o700)
    original_cache = sys.pycache_prefix
    sys.pycache_prefix = str(output / "unused-bytecode")
    audit = Audit(root, output, expected, selection["expected_project_modules"])
    sys.addaudithook(audit)
    started = time.time_ns()
    report = {"schema": "heptakernel.linux-bitmap-onto-v1-source-audit.v1",
              "status": "FAILED", "scope": "One frozen Python source suite and independent integer evidence inspection",
              "root": str(root), "output": str(output),
              "selection": selection_identity, "inputs_manifest": inputs_identity,
              "pycache_prefix": {"old": original_cache, "new": sys.pycache_prefix},
              "started_unix_ns": started,
              "source_read_scope": "Full outer snapshots are separate from the actual suite read set; neither is described as a minimal functional closure."}
    module = result = None
    fatal = None
    before, after, observations, loaded = {}, {}, {}, {}
    inner_report = inner_identity = suite_returncode = None
    counters, totals, methods_before = {}, {}, []
    stdout_path, stderr_path = output / "stdout.txt", output / "stderr.txt"
    with stdout_path.open("w", encoding="utf-8", newline="") as stdout, \
            stderr_path.open("w", encoding="utf-8", newline="") as stderr:
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            try:
                before = inventory(root)
                require(before == expected, "complete source tree before differs")
                snapshots = output / "sources"
                snapshots.mkdir()
                for relative, pin in before.items():
                    raw, actual = stable(root / relative)
                    require(actual == pin, "snapshot input changed")
                    target = snapshots / relative
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_bytes(raw)
                    target.chmod(pin["mode"])
                    require(stable(target)[1] == pin, "snapshot bytes and mode")
                sys.path[:0] = [str(root / "tools"), str(root / "tests")]
                audit.phase = "suite"
                module = importlib.import_module(MODULE)
                control_class = getattr(module, "OntoControls")
                methods_before = sorted(name for name in vars(control_class) if name.startswith("test_"))
                require(methods_before == sorted(selection["test_methods"]) and len(methods_before) == 20,
                        "exact twenty frozen methods")
                require(all(value == 0 for value in module.vm.COUNTERS.values()),
                        "no interpreter work before this single suite")
                suite = unittest.defaultTestLoader.loadTestsFromTestCase(control_class)
                require(suite.countTestCases() == 20, "complete original test collection")
                result = unittest.TextTestRunner(stream=stderr, verbosity=2).run(suite)
                suite_returncode = 0 if result.wasSuccessful() else 1
            except BaseException as error:
                fatal = {"type": type(error).__name__, "message": str(error)}
                traceback.print_exc(file=stderr)
            finally:
                audit.phase = "evidence"
                try:
                    require(module is not None and result is not None, "suite imported and returned a real unittest result")
                    for name, stem in LISTS:
                        rows = getattr(module, name, None)
                        require(type(rows) is list, "actual original list: " + name)
                        path = suite_output / (stem + ".jsonl")
                        with path.open("x", encoding="utf-8", newline="") as stream:
                            for row in rows:
                                stream.write(json.dumps(row, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n")
                        path.chmod(0o644)
                        raw, actual = stable(path)
                        require(raw.count(b"\n") == len(rows) and (not raw or raw.endswith(b"\n")),
                                "complete original JSONL line count")
                        observations[name] = {"path": str(path), "rows": len(rows), **actual}
                    report.update(inspect_lists(module, selection, root, observations))
                    counters = report["vm_counters"]
                    totals = report["ordinary_observation_totals"]
                except BaseException as error:
                    fatal = fatal or {"type": type(error).__name__, "message": str(error)}
                    traceback.print_exc(file=stderr)
                try:
                    for name, imported in sorted(sys.modules.items()):
                        location = getattr(imported, "__file__", None)
                        if not location:
                            continue
                        path = Path(location).resolve()
                        if inside(path, root):
                            relative = path.relative_to(root).as_posix()
                            require(relative in expected, "undeclared project module path")
                            loaded[name] = {"path": relative, **stable(path)[1]}
                    audit.phase = "after"
                    after = inventory(root)
                    require(after == expected == before, "source input changed during suite")
                    require(not audit.forbidden, "forbidden operations observed")
                    require(set(loaded) == set(selection["expected_project_modules"]) and len(loaded) == 4,
                            "exact four loaded project modules")
                except BaseException as error:
                    fatal = fatal or {"type": type(error).__name__, "message": str(error)}
                    traceback.print_exc(file=stderr)
                if result is not None:
                    inner_report = {
                        "schema": "heptakernel.linux-bitmap-onto-v1-source-controls.v1",
                        "producer": "Outer unittest runner over the unchanged frozen OntoControls class",
                        "status": "PASS" if result.wasSuccessful() and not result.skipped else "FAILED",
                        "tests_run": result.testsRun, "failures": len(result.failures),
                        "errors": len(result.errors), "skipped": len(result.skipped),
                        "failure_details": [{"test": test.id(), "traceback": detail} for test, detail in result.failures],
                        "error_details": [{"test": test.id(), "traceback": detail} for test, detail in result.errors],
                        "skipped_details": [{"test": test.id(), "reason": reason} for test, reason in result.skipped],
                        "methods_collected": methods_before, "suite_returncode": suite_returncode,
                        "source_inputs_before": before, "source_inputs_after": after,
                        "source_inputs_unchanged": before == after == expected,
                        "observation_streams": {stem: observations.get(name) for name, stem in LISTS},
                        "vm_counters": counters,
                        "source_correctness_profile": report.get("source_correctness_profile"),
                        "original_performance_contract": report.get("original_performance_contract"),
                        "returned_source_variant_counts": report.get("returned_source_variant_counts"),
                        "exceptional_counter_totals": report.get("exceptional_counter_totals"),
                        "failed_contexts_reconstructed": 0,
                        "compiler_invocations": 0, "decoder_invocations": 0, "gate_calls": 0,
                        "native_loads": 0, "native_calls": 0, "guest_executions": 0}
                    inner_identity = write_json(suite_output / "report.json", inner_report)
    audit.phase = "final"
    stdout_raw, stdout_identity = stable(stdout_path)
    stderr_raw, stderr_identity = stable(stderr_path)
    test_lines = [line for line in stderr_raw.decode("utf-8").splitlines() if line.startswith("test_")]
    observed_methods = [line.split(" ", 1)[0] for line in test_lines]
    if inner_report is not None and inner_report["status"] == "PASS":
        if (sorted(observed_methods) != sorted(selection["test_methods"]) or len(test_lines) != 20 or
                not all(line.endswith(" ... ok") for line in test_lines)):
            fatal = fatal or {"type": "EvidenceError", "message": "complete twenty original verbose method results"}
    report.update({"source_inputs_before": before, "source_inputs_after": after,
                   "source_input_count": len(expected), "source_bytes_modes_unchanged": before == after == expected,
                   "source_reads_by_phase": {phase: sorted(paths) for phase, paths in audit.reads.items()},
                   "suite_read_paths": sorted(audit.reads.get("suite", set())),
                   "actual_read_paths": sorted(set().union(*audit.reads.values()) if audit.reads else set()),
                   "loaded_project_modules": loaded, "loaded_project_module_count": len(loaded),
                   "raw_observations": observations, "forbidden_attempts": audit.forbidden,
                   "standard_library_imports": sorted(audit.stdlib_imports),
                   "python_code_exec_events": audit.python_exec_events, "descriptor_open_events": audit.fd_reads,
                   "tests": 0 if inner_report is None else inner_report["tests_run"],
                   "failures": None if inner_report is None else inner_report["failures"],
                   "errors": None if inner_report is None else inner_report["errors"],
                   "observed_original_methods": observed_methods,
                   "suite_returncode": suite_returncode,
                   "original_suite_report": {"path": str(suite_output / "report.json"), "identity": inner_identity,
                                             "origin": "Actual outer-runner serialization of the unittest result, not a pre-existing project main() report"},
                   "fatal": fatal, "stdout": stdout_identity, "stderr": stderr_identity,
                   "execution": {"compiler": 0, "decoder": 0, "gate": 0,
                                 "subject_loads": 0, "subject_calls": 0, "guest": 0,
                                 "observer": "Original qualified audit hook rejects subprocess/exec/spawn/fork/ctypes/socket events before project imports"}})
    if (inner_report is not None and inner_report["status"] == "PASS" and
            inner_report["tests_run"] == 20 and suite_returncode == 0 and fatal is None and
            not audit.forbidden and before == after == expected):
        report["status"] = "PASS"
    report["finished_unix_ns"] = time.time_ns()
    report_identity = write_json(output / "report.json", report)
    print(json.dumps({"status": report["status"], "tests": report["tests"],
                      "failures": report["failures"], "errors": report["errors"],
                      "source_inputs": len(expected), "project_modules": len(loaded),
                      "corpus_observations": observations.get("OBSERVATIONS", {}).get("rows", 0),
                      "report": str(output / "report.json"), "report_sha256": report_identity["sha256"]}, sort_keys=True))
    return 0 if report["status"] == "PASS" else 1

# Repository entry: explicit correctness profile, unchanged frozen78 input tuple.
ENTRY_PARENT_AUDITOR_GIT = "1d6197ba844d0a7ec4b3f266fb896af249217776"
ENTRY_CORE_FINAL_GIT = "5d48c6d90781a30938744227e97c7720d5c930da"
ENTRY_SELECTION_TEMPLATE_GIT = "84e85c234c1328e351d566106d799e60efef78ff"
ENTRY_SOURCE_MANIFEST_GIT = "c3abb9ad6af82ec2c22f76d15ed991b5bbe26b00"
ENTRY_PROFILE = "onto-source-correctness-v1"
ENTRY_SELECTION_TEMPLATE_RAW = r'''{
  "canonical_call_depths": {
    "native_linux_bitmap_onto32_v1": 4,
    "native_linux_bitmap_onto64_v1": 4,
    "onto_apply_byte": 2,
    "onto_deposit_byte": 1,
    "onto_live_bytes": 3,
    "onto_validate": 1,
    "onto_zero_bytes": 1
  },
  "canonical_call_graph": {
    "native_linux_bitmap_onto32_v1": [
      "onto_live_bytes",
      "onto_validate",
      "onto_zero_bytes"
    ],
    "native_linux_bitmap_onto64_v1": [
      "onto_live_bytes",
      "onto_validate",
      "onto_zero_bytes"
    ],
    "onto_apply_byte": [
      "onto_deposit_byte"
    ],
    "onto_deposit_byte": [],
    "onto_live_bytes": [
      "onto_apply_byte"
    ],
    "onto_validate": [],
    "onto_zero_bytes": []
  },
  "core_final": "5d48c6d90781a30938744227e97c7720d5c930da",
  "core_manifest": {
    "bytes": 25533,
    "git_blob": "c3abb9ad6af82ec2c22f76d15ed991b5bbe26b00",
    "mode": 420,
    "sha256": "d8cb802622b18089f86c4d108a00b704ef02e51c9cce9b4b7bc39c8ae09efd48"
  },
  "execution_scope": "New isolated Onto78 source-only tuple. PREP copies and inspects immutable source/AST and independent live-arena mathematics only. SOURCE runs the twenty unchanged OntoControls once under the explicitly selected onto-source-correctness-v1 (524288 instructions/65536 blocks). Original-performance defaults remain 65536/8192 and BLOCKED; no compiler/native/guest or default-runtime qualification is inherited.",
  "expected_counts": {
    "HIA_blocks": 36,
    "HIA_functions": 7,
    "HIA_instructions": 210,
    "active_frames_max": 4,
    "ast_modules": 4,
    "corpus": 3984,
    "goldens": 1024,
    "linux_definitions": 34,
    "linux_files": 39,
    "literal_profile_observations": 128,
    "literal_tuples": 64,
    "physical_parameters_max": 12,
    "source_file_bytes": 1554768,
    "source_files": 78,
    "test_methods": 20,
    "typed_parameters_max": 11
  },
  "expected_project_modules": [
    "linux_bitmap_onto_v1_cases",
    "linux_bitmap_onto_v1_reference",
    "linux_bitmap_onto_v1_typed_vm",
    "test_linux_bitmap_onto_v1"
  ],
  "explicit_source_correctness_profile": {
    "block_fuel": 65536,
    "explicit_selection_required": true,
    "instruction_fuel": 524288,
    "name": "onto-source-correctness-v1",
    "purpose": "Bound SOURCE interpreter verification of the same unchanged full domain only. This does not change any other module/default or satisfy the original performance contract."
  },
  "export_order": [
    "native_linux_bitmap_onto32_v1",
    "native_linux_bitmap_onto64_v1"
  ],
  "files": [
    {
      "bytes": 4436,
      "git_blob": "a4b8a2a59ba99c11187cd93c8b0ca402088cd28f",
      "mode": 420,
      "origin": "immutable_git_bundle",
      "path": "compatibility/hia-link-disjoint-toolchain-lock.json",
      "sha256": "c05b0f5e5b788eef41862db23e42f9111c34405211201d9b9099beb48768cf04"
    },
    {
      "bytes": 6881,
      "git_blob": "874bead4d62b8544bb981fc4f4fbf3522c10a9bf",
      "mode": 420,
      "origin": "immutable_git_bundle",
      "path": "compatibility/native-linux-bitmap-onto-v1-abi.json",
      "sha256": "674617bf41b9077fba44480b4eae0cd6c9458e81c117fe395ea46b1704d08905"
    },
    {
      "bytes": 41173,
      "git_blob": "15cf1cfe1635800ad93a13b27a2424b83c355d6c",
      "mode": 420,
      "origin": "immutable_git_bundle",
      "path": "compatibility/native-linux-bitmap-onto-v1-linux-source-lock.json",
      "sha256": "30874443613c91a8451d27afa6826e70b28af674c97263e363147a9c8c58bb12"
    },
    {
      "bytes": 7548,
      "git_blob": "2cb6a1d34f9fdd2cfceb60f9278cc365fbbb236e",
      "mode": 420,
      "origin": "immutable_git_bundle",
      "path": "docs/native-linux-bitmap-onto-v1.md",
      "sha256": "426dc2bee55bdcf478577898ce0e0ba2625ea7e1217ed6a0aee16c79823cc7e6"
    },
    {
      "bytes": 16266,
      "git_blob": "f3eddbc1e782c42f0f5b6c829c954507850d9ff7",
      "mode": 420,
      "origin": "immutable_git_bundle",
      "path": "src/linux_bitmap_onto_v1.hepta",
      "sha256": "caabed13868bc84f45e820334ea89fd85e468bec590450dfd3c33fee95f349c4"
    },
    {
      "bytes": 1890,
      "git_blob": "22c6032d7709c08e851a20ab0f15b015e31e470b",
      "mode": 420,
      "origin": "immutable_git_bundle",
      "path": "tests/fixtures/linux_bitmap_onto_v1/blocked-baseline-cost.json",
      "sha256": "16ba60983fb1284cec3e070f2df65d71732ab8c0568b25b63729fc1f4a0db45b"
    },
    {
      "bytes": 535,
      "git_blob": "63d86dfb9ea1b14da6715c6c39f07c42be3e85c6",
      "mode": 420,
      "origin": "immutable_git_bundle",
      "path": "tests/fixtures/linux_bitmap_onto_v1/case-census.json",
      "sha256": "bb3c51dfb137e7e58ebd1d681d524b8fd392f24021caafcb772c37bd4032de5a"
    },
    {
      "bytes": 3253,
      "git_blob": "cb5d401d091a9f3374a17305bb51e54382d15990",
      "mode": 420,
      "origin": "immutable_git_bundle",
      "path": "tests/fixtures/linux_bitmap_onto_v1/case-generator.js.txt",
      "sha256": "e6b82538724077149f0b79c5b896e77d9328b0af556ac47348bd0551e6066ed7"
    },
    {
      "bytes": 1284,
      "git_blob": "870554fbba9655c35cd81a139cb8246ece8750d0",
      "mode": 420,
      "origin": "immutable_git_bundle",
      "path": "tests/fixtures/linux_bitmap_onto_v1/case-plan.json",
      "sha256": "3dbe75d5e3a85721445f076e0eb16ac07714b4e86d5aacddbf509b6fa7643c4e"
    },
    {
      "bytes": 10898,
      "git_blob": "e2a00301923a06eb8893b5c8d4d4dec82c96a985",
      "mode": 420,
      "origin": "immutable_git_bundle",
      "path": "tests/fixtures/linux_bitmap_onto_v1/cases-whole-inverse.json",
      "sha256": "4ba855024dbc9cd0e25fefb9c093a5e9639f1053986a9f58d134e6c4ff137bd0"
    },
    {
      "bytes": 2333,
      "git_blob": "eb265b107423fa0e082c3ac50b3085ac6c55be34",
      "mode": 420,
      "origin": "immutable_git_bundle",
      "path": "tests/fixtures/linux_bitmap_onto_v1/control-plan.json",
      "sha256": "d3e2fdf8033c781c0d6f723fd2de80888d1f07d5ee7bebb4df1f3763a668e931"
    },
    {
      "bytes": 92509,
      "git_blob": "806a13d8e41b287ad44e966b662d4488a6dc8b4c",
      "mode": 420,
      "origin": "immutable_git_bundle",
      "path": "tests/fixtures/linux_bitmap_onto_v1/controls-whole-inverse.json",
      "sha256": "eb11cbc415b6eb50fdc3d005080ab1d3bfaf1cdc33d20e5a2fd894d4ef2af509"
    },
    {
      "bytes": 9801,
      "git_blob": "702982e50decbf8e79a4196b61c96cdae922e69c",
      "mode": 420,
      "origin": "immutable_git_bundle",
      "path": "tests/fixtures/linux_bitmap_onto_v1/hia-builder.js.txt",
      "sha256": "435e13c15adaf0e17329399ccfbf94223b6d7237dd00a7d2931ee211f66c4e5e"
    },
    {
      "bytes": 22666,
      "git_blob": "3bb6c2f99235bc2d348e2f2052f175b89c670c91",
      "mode": 420,
      "origin": "immutable_git_bundle",
      "path": "tests/fixtures/linux_bitmap_onto_v1/hia-whole-inverse.json",
      "sha256": "f13bce3517edc352d561517572c05691b6b3db78d0a89a096ff82fde1c74b0a7"
    },
    {
      "bytes": 590365,
      "git_blob": "754111e7b8d2ba32cf449c6bbfacaf10baeef526",
      "mode": 420,
      "origin": "immutable_git_bundle",
      "path": "tests/fixtures/linux_bitmap_onto_v1/literal-goldens.json",
      "sha256": "36e95090192d324eaba3d6174778f279d323430982d75d43e5833ec739f5dcef"
    },
    {
      "bytes": 2080,
      "git_blob": "45ef0aaa03470a7fd6c3de9693519be1b824f4be",
      "mode": 420,
      "origin": "immutable_git_bundle",
      "path": "tests/fixtures/linux_bitmap_onto_v1/literal-input-generator.js.txt",
      "sha256": "7e7467fdf817a5449ebbf90a398aa9c1125f79262347dc605c412cd9f550d134"
    },
    {
      "bytes": 13894,
      "git_blob": "a9b1bc55b3add9e035ed2af687fb1ce647818c9b",
      "mode": 420,
      "origin": "immutable_git_bundle",
      "path": "tests/fixtures/linux_bitmap_onto_v1/live-byte-lemma.json",
      "sha256": "e95d1c954cb64df964cb2fc30c13286be2422aaaa9f0b31967da18e39de9d19c"
    },
    {
      "bytes": 4760,
      "git_blob": "16ec0b4256f563cb15cdd1495ace3314ea9a6a51",
      "mode": 420,
      "origin": "immutable_git_bundle",
      "path": "tests/fixtures/linux_bitmap_onto_v1/original-value-contract.json",
      "sha256": "5a557c62aa74e79c56297ad2426c94e5f02428adcbcff821b730055437261644"
    },
    {
      "bytes": 8521,
      "git_blob": "729342f8c993c1eaf1df3c5dde9dfca012175804",
      "mode": 420,
      "origin": "immutable_git_bundle",
      "path": "tests/fixtures/linux_bitmap_onto_v1/parent-baseline-generator.js.txt",
      "sha256": "6729ceb4c971b15a96221796bba19801759e55a854c7baf72d739d767b789bb8"
    },
    {
      "bytes": 13338,
      "git_blob": "0b34146658418d10f790a5de1be46b70d25deb10",
      "mode": 420,
      "origin": "immutable_git_bundle",
      "path": "tests/fixtures/linux_bitmap_onto_v1/parent-baseline.hepta.txt",
      "sha256": "2d0a09c35172e7b4d4032e5618c0de89f92c3be0fdf48b6401d43f887b2078c8"
    },
    {
      "bytes": 4529,
      "git_blob": "43dd2293c30231aed47200e0671a7ed8889a9cd5",
      "mode": 420,
      "origin": "immutable_git_bundle",
      "path": "tests/fixtures/linux_bitmap_onto_v1/parent-fold-cases.py.txt",
      "sha256": "eb43bff0e700df83c208c273f1969bbe685d1ea10f29c702dc7ce83520a31e0f"
    },
    {
      "bytes": 33574,
      "git_blob": "f05161abb087534b66706ba0817e0a04c5f379be",
      "mode": 420,
      "origin": "immutable_git_bundle",
      "path": "tests/fixtures/linux_bitmap_onto_v1/parent-fold-controls.py.txt",
      "sha256": "9e6a93ae0b8451c19a51325e8fb3d761829b0436b25670e4b9c4e9cabaf15ab2"
    },
    {
      "bytes": 2703,
      "git_blob": "11aa2797fb7846d1b68fc35763434aca5800520f",
      "mode": 420,
      "origin": "immutable_git_bundle",
      "path": "tests/fixtures/linux_bitmap_onto_v1/parent-fold-reference.py.txt",
      "sha256": "5b57cf1c7ad9ad6d285f0c70c3a0dc0ca264778c460c2270ad6e707a4e8e29ad"
    },
    {
      "bytes": 21661,
      "git_blob": "5c0667b25b842a9671194a3b5f02e12b752b9833",
      "mode": 420,
      "origin": "immutable_git_bundle",
      "path": "tests/fixtures/linux_bitmap_onto_v1/parent-fold-typed-vm.py.txt",
      "sha256": "24046d5ef0cc37715239da055698ef61b1a085600697dc269bd47832c7a3d1d0"
    },
    {
      "bytes": 17998,
      "git_blob": "b7e18853a85366265d88a09b3de8e1723d0e24e9",
      "mode": 420,
      "origin": "immutable_git_bundle",
      "path": "tests/fixtures/linux_bitmap_onto_v1/parser-refusals.json",
      "sha256": "5b7b8b0ca634ee25cfde40a60f80f17b212a33e13fa958e14c4dc95a5b19c44b"
    },
    {
      "bytes": 20723,
      "git_blob": "eb2d086258503e6e4e9b5aa16ccb059eebe1d4b3",
      "mode": 420,
      "origin": "immutable_git_bundle",
      "path": "tests/fixtures/linux_bitmap_onto_v1/pinned-hia-opcodes.py.txt",
      "sha256": "05d09dad1057b9a929389ac80de1fddf533652e63160434ace41818c22f0289b"
    },
    {
      "bytes": 6140,
      "git_blob": "5459b0bcd8c0889050c21f4403fb7442ec2031ce",
      "mode": 420,
      "origin": "immutable_git_bundle",
      "path": "tests/fixtures/linux_bitmap_onto_v1/reference-whole-inverse.json",
      "sha256": "760e078137d7a410d86a4430f0e3044ad86a3729c2d84344cf0eebebb4fce335"
    },
    {
      "bytes": 4451,
      "git_blob": "0f04bddfab828007e28951f04d7b0392471884fd",
      "mode": 420,
      "origin": "immutable_git_bundle",
      "path": "tests/fixtures/linux_bitmap_onto_v1/semantic-mutant-generator.js.txt",
      "sha256": "71bb2124f01aaedbba777783bfd40259c4d999d07cb434d09f312ab77e3711fb"
    },
    {
      "bytes": 197971,
      "git_blob": "cb382fefab309538b1dbe7a26b3750910102c77f",
      "mode": 420,
      "origin": "immutable_git_bundle",
      "path": "tests/fixtures/linux_bitmap_onto_v1/semantic-mutants.json",
      "sha256": "ba034f8efc78f03a7703740417630bcb73113bfb8abcbf7fbc7238f6e97ab4fb"
    },
    {
      "bytes": 1357,
      "git_blob": "2fc25185c429ad2f50a5c27d02b4dadfa1522e24",
      "mode": 420,
      "origin": "immutable_git_bundle",
      "path": "tests/fixtures/linux_bitmap_onto_v1/source-correctness-budget.json",
      "sha256": "485286d0bb9ef2a4191d2597ed231413961084fe0637272ffba4da2ed6cb55ea"
    },
    {
      "bytes": 5271,
      "git_blob": "8cc16a78f1caf4224d1659cfdac2259ca78dc3db",
      "mode": 420,
      "origin": "immutable_git_bundle",
      "path": "tests/fixtures/linux_bitmap_onto_v1/static-cost-checker.js.txt",
      "sha256": "82b96f6e6a3a3321549b4a3a6ad7fc04b5701d8608464a78a4aee84a3086721c"
    },
    {
      "bytes": 16000,
      "git_blob": "501097ae4a141be735e88915f1c37130b5d5f257",
      "mode": 420,
      "origin": "immutable_git_bundle",
      "path": "tests/fixtures/linux_bitmap_onto_v1/static-cost.json",
      "sha256": "64a3d0898eecded0c6c22ead531e1a45a438e247741c998925d6366ba09e6bb8"
    },
    {
      "bytes": 6072,
      "git_blob": "6226d3cc97954552a8fd6aea1273978ddcd40bb0",
      "mode": 420,
      "origin": "immutable_git_bundle",
      "path": "tests/fixtures/linux_bitmap_onto_v1/static-structure-checker.js.txt",
      "sha256": "f41b5a8249fec02e3d7ddda155c2738a7d2626e30dfc97fc6660664b402aa91d"
    },
    {
      "bytes": 46348,
      "git_blob": "52c05273e294f1aa96996d79acb4e28ba957e185",
      "mode": 420,
      "origin": "immutable_git_bundle",
      "path": "tests/fixtures/linux_bitmap_onto_v1/typed-vm-whole-inverse.json",
      "sha256": "858d314f8c8de5888576678f56e9f3cd891a5c674542076914922d4674e40e5a"
    },
    {
      "bytes": 2276,
      "git_blob": "686d36b037f54e1a04c8e6785abb278a8270bcb5",
      "mode": 420,
      "origin": "immutable_git_bundle",
      "path": "tests/fixtures/linux_bitmap_onto_v1/word-live-model.js.txt",
      "sha256": "9be0907d20cc39bd86f8e6b35631fc05b141a48a1cf1eabb3f5d37747734293e"
    },
    {
      "bytes": 5367,
      "git_blob": "6696f9a51151cb8418741cbb0f8ca3cc323df94b",
      "mode": 420,
      "origin": "immutable_git_bundle",
      "path": "tests/linux_bitmap_onto_v1_cases.py",
      "sha256": "b4476b002417ca426b15985abd8b3a7fdb2548e2ba7119b3532e6db2e7df5b86"
    },
    {
      "bytes": 2627,
      "git_blob": "311c1ea0d06486251f388d9061e6d7a2a92cf5e9",
      "mode": 420,
      "origin": "immutable_git_bundle",
      "path": "tests/linux_bitmap_onto_v1_reference.py",
      "sha256": "979be11eebd995962ba0652c4718171f7642c93e91247e4ce87aaba97555555c"
    },
    {
      "bytes": 23804,
      "git_blob": "08b78fe782b717aed88dfa754871adc09fb6b853",
      "mode": 420,
      "origin": "immutable_git_bundle",
      "path": "tests/linux_bitmap_onto_v1_typed_vm.py",
      "sha256": "fc9e23433646c4a7b198f9bef48fb466d55b702562b4b34e284a78f2bca48ad5"
    },
    {
      "bytes": 11342,
      "git_blob": "c2ce213f2b9bf66960fe9ad9884b312875389db2",
      "mode": 420,
      "origin": "immutable_git_bundle",
      "path": "tests/linux_reference/bitmap_onto_locked/arch/x86/include/asm/bitops.h",
      "sha256": "90f9020b5b66d4d042cee0ed601133d77b27878fb2c839e8fe79fc36e58d7008"
    },
    {
      "bytes": 321,
      "git_blob": "5d72c84588388793d0d54a21b8252c48af3347d6",
      "mode": 420,
      "origin": "immutable_git_bundle",
      "path": "tests/linux_reference/bitmap_onto_locked/arch/x86/include/uapi/asm/bitsperlong.h",
      "sha256": "8ef5efeb3f25ae47ce03ba892f5caf77631b1257715fc12de72c21e61db17e43"
    },
    {
      "bytes": 895,
      "git_blob": "3a899c626fdc35d98a0aa3026a5196e87fdef6f6",
      "mode": 420,
      "origin": "immutable_git_bundle",
      "path": "tests/linux_reference/bitmap_onto_locked/include/asm-generic/bitops/__ffs.h",
      "sha256": "1e7c8db53caf177033f9832966fd2eac8c9a834cc46ac717646359d6140b7939"
    },
    {
      "bytes": 555,
      "git_blob": "c2705e1d220d1567186ecfc219c075fbe1aa0ba4",
      "mode": 420,
      "origin": "immutable_git_bundle",
      "path": "tests/linux_reference/bitmap_onto_locked/include/asm-generic/bitops/arch_hweight.h",
      "sha256": "409a1e3a13097682ec788a0d708394a9fcdada6ac5fb264ff5c2eb0ec4d13be5"
    },
    {
      "bytes": 1711,
      "git_blob": "149faeeeeaf2cca1dbc62891c8314bf5ab07e416",
      "mode": 420,
      "origin": "immutable_git_bundle",
      "path": "tests/linux_reference/bitmap_onto_locked/include/asm-generic/bitops/const_hweight.h",
      "sha256": "9bbc94bc89ae521e00be3fea4c2bc1e33fc7b4bf9b8cfd87df2c46236efe84c4"
    },
    {
      "bytes": 325,
      "git_blob": "0d010085fdecf824398353aa3116a6cf9556e921",
      "mode": 420,
      "origin": "immutable_git_bundle",
      "path": "tests/linux_reference/bitmap_onto_locked/include/asm-generic/bitops/ffz.h",
      "sha256": "2670e993fa25298639d89f63921d0ae7e8bcb1094a4e2ffb7460187f648cc839"
    },
    {
      "bytes": 5310,
      "git_blob": "564a8c675d85898a601e889ab471880ef70c8068",
      "mode": 420,
      "origin": "immutable_git_bundle",
      "path": "tests/linux_reference/bitmap_onto_locked/include/asm-generic/bitops/generic-non-atomic.h",
      "sha256": "2a8c37f42a26734a4313527789c6ad5b0e3437558820456b3e64c08f497b5e80"
    },
    {
      "bytes": 254,
      "git_blob": "6bf1bba83589686c1e628be659bebbace97a77e3",
      "mode": 420,
      "origin": "immutable_git_bundle",
      "path": "tests/linux_reference/bitmap_onto_locked/include/asm-generic/bitops/hweight.h",
      "sha256": "68be7f56214439269a08215058fa7d718c5b6a5a4ba3ad3b97589f7e8c397e33"
    },
    {
      "bytes": 3054,
      "git_blob": "c010d54275e4a0694855dba047c487cb7d237e6b",
      "mode": 420,
      "origin": "immutable_git_bundle",
      "path": "tests/linux_reference/bitmap_onto_locked/include/asm-generic/bitops/instrumented-atomic.h",
      "sha256": "402f373f077d388f87a83220b0ce3e2ec969dfe842c5511cd212b82874352345"
    },
    {
      "bytes": 4863,
      "git_blob": "2b238b161a6206e6702a34523ee4043d7dd65d96",
      "mode": 420,
      "origin": "immutable_git_bundle",
      "path": "tests/linux_reference/bitmap_onto_locked/include/asm-generic/bitops/instrumented-non-atomic.h",
      "sha256": "d11acfb0ed2115e39ec54a926e9b7766f4bddfd0679d06eccce47260cc0a0547"
    },
    {
      "bytes": 1466,
      "git_blob": "90e8aeebfd2f46bdbdced5651ada7cf7c521e3e0",
      "mode": 420,
      "origin": "immutable_git_bundle",
      "path": "tests/linux_reference/bitmap_onto_locked/include/asm-generic/bitsperlong.h",
      "sha256": "58688a0731af94e310110556ea672760474e07745ec38fb5d5217cccbe5b2f7b"
    },
    {
      "bytes": 863,
      "git_blob": "a248545f1e18ca3919a3971fa2df23ec09194807",
      "mode": 420,
      "origin": "immutable_git_bundle",
      "path": "tests/linux_reference/bitmap_onto_locked/include/asm-generic/int-ll64.h",
      "sha256": "6adf196af7b0af7c4175e8c749f2acfcda2ffb59b926bb6b665182b0d6d6720a"
    },
    {
      "bytes": 139,
      "git_blob": "55debf105a5d610c592e5c53a4153018ea1ae2c6",
      "mode": 420,
      "origin": "immutable_git_bundle",
      "path": "tests/linux_reference/bitmap_onto_locked/include/linux/align.h",
      "sha256": "4da2b94e368dab1745dc81e83bd29f580c6620e4f3fa19c871a77b10c31bee36"
    },
    {
      "bytes": 31839,
      "git_blob": "7df1573a409c3c4959d119c337672965e27d5102",
      "mode": 420,
      "origin": "immutable_git_bundle",
      "path": "tests/linux_reference/bitmap_onto_locked/include/linux/bitmap.h",
      "sha256": "394f0003abc46eae306b4eaacf1467aaa5afed74618b2585945a5848f822d38f"
    },
    {
      "bytes": 10494,
      "git_blob": "657eab2725ceff50516fd807458620c5ea5a1b86",
      "mode": 420,
      "origin": "immutable_git_bundle",
      "path": "tests/linux_reference/bitmap_onto_locked/include/linux/bitops.h",
      "sha256": "fdee528a2e2a17a568d305dd40cfa6f1bea510e155a0ed32df53bfda47a45209"
    },
    {
      "bytes": 2901,
      "git_blob": "b7509f15718e620d5508040e84c456c9ce96618f",
      "mode": 420,
      "origin": "immutable_git_bundle",
      "path": "tests/linux_reference/bitmap_onto_locked/include/linux/bits.h",
      "sha256": "6a9733a90bf9287535cbe4b5da6362d7107c1fc505bf2b24186ac3c7f514a77c"
    },
    {
      "bytes": 100,
      "git_blob": "81b8aae5a8559c9fabf0665c48d8e8659db4f239",
      "mode": 420,
      "origin": "immutable_git_bundle",
      "path": "tests/linux_reference/bitmap_onto_locked/include/linux/const.h",
      "sha256": "17aaf8663019f1988881952a031fa12aefa9127af9ea1d546202af632b2f0adf"
    },
    {
      "bytes": 1481,
      "git_blob": "8b0c754bab02562b28ac7e7a539c7652764cdbb7",
      "mode": 420,
      "origin": "immutable_git_bundle",
      "path": "tests/linux_reference/bitmap_onto_locked/include/linux/errno.h",
      "sha256": "e49469284a3014e6cbca27f852a75e4e540818d38b33edff7eb2c4fe8dd268c6"
    },
    {
      "bytes": 21149,
      "git_blob": "a129f8205fb6c6698db29195b841f353462b73d3",
      "mode": 420,
      "origin": "immutable_git_bundle",
      "path": "tests/linux_reference/bitmap_onto_locked/include/linux/find.h",
      "sha256": "2cca3fbff1a9ab1492690f8b986f05e4f1209f40b0264c1894cbba35425e2571"
    },
    {
      "bytes": 10206,
      "git_blob": "a0158db54a04117d2ce8a72f22dafc4df8299c3a",
      "mode": 420,
      "origin": "immutable_git_bundle",
      "path": "tests/linux_reference/bitmap_onto_locked/include/linux/minmax.h",
      "sha256": "1bf125042d9ef0c1892a99d1db8daf85171dd21e2afbe7f99f60a2df97488aa9"
    },
    {
      "bytes": 20051,
      "git_blob": "a8cb6319b4fb7cffea42067464e4de817f8c3761",
      "mode": 420,
      "origin": "immutable_git_bundle",
      "path": "tests/linux_reference/bitmap_onto_locked/include/linux/overflow.h",
      "sha256": "2fe83917dd2718dec8a52c5eb0bb20b4e4bf6e2b2588c9e1a4d36c8a7d97dd3d"
    },
    {
      "bytes": 19201,
      "git_blob": "5702daca4326b7ebbfcecf6a84f710fe75ef8542",
      "mode": 420,
      "origin": "immutable_git_bundle",
      "path": "tests/linux_reference/bitmap_onto_locked/include/linux/string.h",
      "sha256": "4dbc380b35f81d4e3992abae48fbb23b4f392fd28f633d0d96114be166d5dfd5"
    },
    {
      "bytes": 7039,
      "git_blob": "53e0adca4b9fb516e5b7bbcaadeced855fa567b2",
      "mode": 420,
      "origin": "immutable_git_bundle",
      "path": "tests/linux_reference/bitmap_onto_locked/include/linux/types.h",
      "sha256": "d3870af29e62be164368398d5bd0a359ad93e4c1c9ee68ba0b6a5b3757e611b6"
    },
    {
      "bytes": 1107,
      "git_blob": "fadb3f857f2855db40dca88333d977e6a51b4c11",
      "mode": 420,
      "origin": "immutable_git_bundle",
      "path": "tests/linux_reference/bitmap_onto_locked/include/uapi/asm-generic/bitsperlong.h",
      "sha256": "fa25db88dc972820b72f8baf9cea6f39ca7f5bd0cf39182089409f6676fa90b6"
    },
    {
      "bytes": 1612,
      "git_blob": "9653140bff92dd2ee5a261a66dfe6c5687c3e956",
      "mode": 420,
      "origin": "immutable_git_bundle",
      "path": "tests/linux_reference/bitmap_onto_locked/include/uapi/asm-generic/errno-base.h",
      "sha256": "2c148e92b8318deeb767fabd60822113e575ee664ff09a1873aed8f7a495793c"
    },
    {
      "bytes": 5826,
      "git_blob": "bd78e69e0a43f190dffb9870e9cc68d5391f2b8d",
      "mode": 420,
      "origin": "immutable_git_bundle",
      "path": "tests/linux_reference/bitmap_onto_locked/include/uapi/asm-generic/errno.h",
      "sha256": "66a5ad60566fdd62e41701bcfc42bfeca5e5696ad1d47d78981575e0c51622be"
    },
    {
      "bytes": 879,
      "git_blob": "1ed06964257c384b9a8cb0df90a650d043f8f232",
      "mode": 420,
      "origin": "immutable_git_bundle",
      "path": "tests/linux_reference/bitmap_onto_locked/include/uapi/asm-generic/int-ll64.h",
      "sha256": "faca16150492e943a43c83e6b3069531dd498ef15dc612fb2051b88f7da83afc"
    },
    {
      "bytes": 248,
      "git_blob": "7ad4dd01b8bf06ea32de159e04ab96bf2396dec0",
      "mode": 420,
      "origin": "immutable_git_bundle",
      "path": "tests/linux_reference/bitmap_onto_locked/include/uapi/asm-generic/types.h",
      "sha256": "e768a8355242ccf2c18e629ff7cebd9cbeda19e7f6823e16f163efa02ce29d35"
    },
    {
      "bytes": 459,
      "git_blob": "a04afef9efca42f062e142fcb33f5d267512b1e5",
      "mode": 420,
      "origin": "immutable_git_bundle",
      "path": "tests/linux_reference/bitmap_onto_locked/include/uapi/linux/bits.h",
      "sha256": "384a342b436c974782d101b5ba6e43d35c23d93de0f6530b22b513d46ff094e8"
    },
    {
      "bytes": 2185,
      "git_blob": "565f309b9df8b158b8c5f91ccec25b55e957480d",
      "mode": 420,
      "origin": "immutable_git_bundle",
      "path": "tests/linux_reference/bitmap_onto_locked/include/uapi/linux/const.h",
      "sha256": "806c87c44e0a1a267b996c669ef36faeec94fee46bc4513f0d332d2169718855"
    },
    {
      "bytes": 23,
      "git_blob": "70f2bd34e3354bc551ae6d0481f752c642ad6a40",
      "mode": 420,
      "origin": "immutable_git_bundle",
      "path": "tests/linux_reference/bitmap_onto_locked/include/uapi/linux/errno.h",
      "sha256": "a47fb2f49bce0546a1e88805cec954338abb1b2ac87de042166e8e3a74b23261"
    },
    {
      "bytes": 2035,
      "git_blob": "48b933938877d95d6c2a412ed2d7b2e62ace2797",
      "mode": 420,
      "origin": "immutable_git_bundle",
      "path": "tests/linux_reference/bitmap_onto_locked/include/uapi/linux/types.h",
      "sha256": "f22c5bf977c0bb939577ce7aaa3f69c74e2f5cfa4cd42ff6fb768ce119c9c6fd"
    },
    {
      "bytes": 551,
      "git_blob": "02dd8626b5c5aa59d2ee0b15799b6e9adb343f65",
      "mode": 420,
      "origin": "immutable_git_bundle",
      "path": "tests/linux_reference/bitmap_onto_locked/include/vdso/align.h",
      "sha256": "8e7ce9486c193d4a46395d4f14d56c01a0f9e06e95fd4d5bdd9b35a236d98ff8"
    },
    {
      "bytes": 209,
      "git_blob": "388b212088ea6a38383918d9d46b82321b11c3d3",
      "mode": 420,
      "origin": "immutable_git_bundle",
      "path": "tests/linux_reference/bitmap_onto_locked/include/vdso/bits.h",
      "sha256": "ef5190bae70874421bd1cd564885f483787203cb65485af5104d57991238538b"
    },
    {
      "bytes": 196,
      "git_blob": "94b385ad438d3c0e1f120c89a9147cdbac1166b3",
      "mode": 420,
      "origin": "immutable_git_bundle",
      "path": "tests/linux_reference/bitmap_onto_locked/include/vdso/const.h",
      "sha256": "063bec23979bceeb3207d1778776bd86eb44d0f5dd6e30b2b4c39cedc2e32490"
    },
    {
      "bytes": 27989,
      "git_blob": "ed685127a1073b175f8a15352b59749b790dd8d4",
      "mode": 420,
      "origin": "immutable_git_bundle",
      "path": "tests/linux_reference/bitmap_onto_locked/lib/bitmap.c",
      "sha256": "6d4ec405b29e5392f5bbbc5d2314f2dd4e9a68c7aede1d0cbd6e1ed60882fa56"
    },
    {
      "bytes": 8363,
      "git_blob": "5ac52dfce73006660710a6fea5c761745b41ca49",
      "mode": 420,
      "origin": "immutable_git_bundle",
      "path": "tests/linux_reference/bitmap_onto_locked/lib/find_bit.c",
      "sha256": "791aa0c57790c6b75032b27fa6086080a3e85d80c2a1da01fbd45b5f45035da5"
    },
    {
      "bytes": 1971,
      "git_blob": "0dfcafc3fd393dc0f929fdaeb730bdf765b1ad15",
      "mode": 420,
      "origin": "immutable_git_bundle",
      "path": "tests/linux_reference/bitmap_onto_locked/lib/hweight.c",
      "sha256": "303e5b1657a56768bd1b640a068d8f028d5a7f35dbc469a2b279bcea6872a445"
    },
    {
      "bytes": 18566,
      "git_blob": "a3778d5aab4afd2a1f1449ef8984ee6e33d8d56c",
      "mode": 420,
      "origin": "immutable_git_bundle",
      "path": "tests/linux_reference/bitmap_onto_locked/lib/string.c",
      "sha256": "708fd782a7c09e0b04b2eafa87007004ffb81283e0ac37941f59738a9288f497"
    },
    {
      "bytes": 53687,
      "git_blob": "202a11214363c757f903d88f582c635b79edc432",
      "mode": 420,
      "origin": "immutable_git_bundle",
      "path": "tests/test_linux_bitmap_onto_v1.py",
      "sha256": "fe6d1e61c7868db26b13fa98d023efcd40fb6ad0dbbea25df32968076f2ebb1f"
    }
  ],
  "function_contracts": {
    "native_linux_bitmap_onto32_v1": {
      "blocks": 4,
      "effects": [
        "read",
        "write",
        "trap"
      ],
      "instructions": 21,
      "signature": [
        "mutbuf",
        "u64",
        "u64",
        "u64",
        "u64"
      ]
    },
    "native_linux_bitmap_onto64_v1": {
      "blocks": 4,
      "effects": [
        "read",
        "write",
        "trap"
      ],
      "instructions": 21,
      "signature": [
        "mutbuf",
        "u64",
        "u64",
        "u64",
        "u64"
      ]
    },
    "onto_apply_byte": {
      "blocks": 6,
      "effects": [
        "read",
        "write",
        "trap"
      ],
      "instructions": 39,
      "signature": [
        "mutbuf",
        "usize",
        "usize",
        "u64",
        "u8"
      ]
    },
    "onto_deposit_byte": {
      "blocks": 3,
      "effects": [
        "trap"
      ],
      "instructions": 48,
      "signature": [
        "u8",
        "u8"
      ]
    },
    "onto_live_bytes": {
      "blocks": 5,
      "effects": [
        "read",
        "write",
        "trap"
      ],
      "instructions": 31,
      "signature": [
        "mutbuf",
        "usize",
        "usize",
        "usize",
        "usize"
      ]
    },
    "onto_validate": {
      "blocks": 13,
      "effects": [
        "read",
        "trap"
      ],
      "instructions": 46,
      "signature": [
        "mutbuf",
        "u64",
        "u64",
        "u64",
        "u64",
        "u64"
      ]
    },
    "onto_zero_bytes": {
      "blocks": 1,
      "effects": [
        "write",
        "trap"
      ],
      "instructions": 4,
      "signature": [
        "mutbuf",
        "usize",
        "usize"
      ]
    }
  },
  "original_performance_contract": {
    "block_fuel": 8192,
    "fixed_hia_unchanged": true,
    "instruction_fuel": 65536,
    "name": "original-performance",
    "reason": "The same complete-domain source has independent maxima 385103 IR and 40976 blocks; no native or original-performance qualification is claimed.",
    "state": "BLOCKED"
  },
  "paths": {
    "abi": "compatibility/native-linux-bitmap-onto-v1-abi.json",
    "cases": "tests/linux_bitmap_onto_v1_cases.py",
    "controls": "tests/test_linux_bitmap_onto_v1.py",
    "fixture": "tests/fixtures/linux_bitmap_onto_v1",
    "hia": "src/linux_bitmap_onto_v1.hepta",
    "linux_lock": "compatibility/native-linux-bitmap-onto-v1-linux-source-lock.json",
    "reference": "tests/linux_bitmap_onto_v1_reference.py",
    "vm": "tests/linux_bitmap_onto_v1_typed_vm.py"
  },
  "planned_counter_subset": {
    "calls": 5202,
    "parses": 87,
    "returns": 5186
  },
  "planned_observation_counts": {
    "corpus": 3984,
    "goldens": 1024,
    "mutants": 60,
    "parser-refusals": 33,
    "properties": 118,
    "refusals": 196
  },
  "runtime_binding": {
    "base": "PRIVATE_EXACT_BASE",
    "future_source_key": "PRIVATE_EXACT_SOURCE_KEY",
    "root": "PRIVATE_EXACT_SOURCE_ROOT"
  },
  "schema": "heptakernel.bitmap-onto-source-selection-template.v1",
  "test_methods": [
    "test_01_exact_typed_contract_and_profiles",
    "test_02_complete_finite_corpus",
    "test_03_full_literals_at_eight_offsets",
    "test_04_capture_alias_zero_order",
    "test_05_full_raw_words_and_prefix_order",
    "test_06_three_complete_word_prefixes",
    "test_07_exact_alias_and_live_relative_clear",
    "test_08_live_discriminating_literals",
    "test_09_tail_clear_and_no_speculative_original_load",
    "test_10_actual_route_and_scalar_trace",
    "test_11_full_domain_cost_and_original_performance_block",
    "test_12_instruction_fuel_boundary",
    "test_13_block_fuel_boundary_and_profile_isolation",
    "test_14_checked_shift_width_before_access",
    "test_15_primitive_width_fill_and_ordered_observer",
    "test_16_semantic_mutants_return_wrong_values",
    "test_17_parser_refusals",
    "test_18_exact_scalar_and_mutable_view_types",
    "test_19_strict_complete_observer_negatives",
    "test_20_original_lineage_profiles_and_suite_accounting"
  ],
  "whole_inverse_contracts": [
    {
      "candidate": "src/linux_bitmap_onto_v1.hepta",
      "child_key": "child",
      "edits": 4,
      "parent": "parent-baseline.hepta.txt",
      "path": "hia-whole-inverse.json"
    },
    {
      "candidate": "tests/linux_bitmap_onto_v1_typed_vm.py",
      "child_key": "candidate",
      "edits": 3,
      "parent": "parent-fold-typed-vm.py.txt",
      "path": "typed-vm-whole-inverse.json"
    },
    {
      "candidate": "tests/linux_bitmap_onto_v1_reference.py",
      "child_key": "candidate",
      "edits": 1,
      "parent": "parent-fold-reference.py.txt",
      "path": "reference-whole-inverse.json"
    },
    {
      "candidate": "tests/linux_bitmap_onto_v1_cases.py",
      "child_key": "candidate",
      "edits": 1,
      "parent": "parent-fold-cases.py.txt",
      "path": "cases-whole-inverse.json"
    },
    {
      "candidate": "tests/test_linux_bitmap_onto_v1.py",
      "child_key": "candidate",
      "edits": 1,
      "parent": "parent-fold-controls.py.txt",
      "path": "controls-whole-inverse.json"
    }
  ]
}
'''


def repository_pins(root):
    """Validate the fixed literal tuple before importing any project module."""
    template = json.loads(ENTRY_SELECTION_TEMPLATE_RAW)
    require(identity(ENTRY_SELECTION_TEMPLATE_RAW.encode("utf-8"), 0o644)["git_blob"]
            == ENTRY_SELECTION_TEMPLATE_GIT, "whole original selection template")
    require(template["schema"] == "heptakernel.bitmap-onto-source-selection-template.v1"
            and template["runtime_binding"] ==
            {"base": "PRIVATE_EXACT_BASE", "future_source_key": "PRIVATE_EXACT_SOURCE_KEY",
             "root": "PRIVATE_EXACT_SOURCE_ROOT"}, "original template binding contract")
    profile = template["explicit_source_correctness_profile"]
    performance = template["original_performance_contract"]
    require(profile["name"] == ENTRY_PROFILE and profile["explicit_selection_required"] is True
            and (profile["instruction_fuel"], profile["block_fuel"]) == (524288, 65536),
            "explicit source-correctness profile")
    require(performance["name"] == "original-performance"
            and (performance["instruction_fuel"], performance["block_fuel"]) == (65536, 8192)
            and performance["state"] == "BLOCKED" and performance["fixed_hia_unchanged"] is True,
            "original performance contract unchanged")
    expected = {}
    require(type(template["files"]) is list and len(template["files"]) == 78,
            "exact original seventy-eight inputs")
    for row in template["files"]:
        require(type(row) is dict and set(row) == {"path", "origin", *FIELDS}
                and row["origin"] == "immutable_git_bundle", "exact complete source pin fields")
        name = row["path"]
        require(type(name) is str and bool(name), "literal relative source path")
        path = Path(name)
        require(not path.is_absolute() and path.as_posix() == name and
                ".." not in path.parts and "." not in path.parts and name not in expected,
                "unique canonical relative source path")
        require(type(row["bytes"]) is int and row["bytes"] >= 0
                and type(row["mode"]) is int and row["mode"] == 0o644
                and type(row["sha256"]) is str and len(row["sha256"]) == 64
                and all(c in "0123456789abcdef" for c in row["sha256"])
                and type(row["git_blob"]) is str and len(row["git_blob"]) == 40
                and all(c in "0123456789abcdef" for c in row["git_blob"]),
                "fixed source identity types")
        expected[name] = {key: row[key] for key in FIELDS}
    control_path = template["paths"]["controls"]
    raw, found = stable(root / control_path)
    require(found == expected[control_path], "exact frozen Onto controls")
    tree = ast.parse(raw.decode("utf-8"), filename=str(root / control_path))
    classes = [node for node in tree.body
               if isinstance(node, ast.ClassDef) and node.name == "OntoControls"]
    require(len(classes) == 1, "one original Onto suite")
    methods = sorted(node.name for node in classes[0].body
                     if isinstance(node, ast.FunctionDef) and node.name.startswith("test_"))
    require(methods == template["test_methods"] and len(methods) == 20,
            "exact original twenty methods")
    modules = template["expected_project_modules"]
    require(type(modules) is list and len(modules) == len(set(modules)) == 4
            and {"tests/" + name + ".py" for name in modules} <= set(expected),
            "complete four-module declared source closure")
    return template, dict(sorted(expected.items()))


def repository_entry():
    """Copy exact canonical inputs, then invoke the audited SOURCE main once."""
    parser = argparse.ArgumentParser(
        description="Onto twenty source checks under an explicitly selected correctness profile")
    parser.add_argument("--root", default=str(Path(__file__).resolve().parents[1]))
    parser.add_argument("--output", required=True)
    parser.add_argument("--profile", choices=(ENTRY_PROFILE,), required=True,
                        help="required opt-in; original-performance remains BLOCKED")
    args = parser.parse_args()
    require(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
            and not sys.flags.optimize and __debug__, "required -I -S -B process with assertions")
    require(args.profile == ENTRY_PROFILE, "explicit correctness profile only")
    checkout, output = Path(args.root), Path(args.output)
    require(str(checkout) == args.root and str(output) == args.output,
            "literal canonical input path spelling")
    require(checkout.is_absolute() and checkout.resolve() == checkout and checkout.is_dir(),
            "canonical checkout root")
    require(output.is_absolute() and output.resolve() == output
            and not inside(output, checkout) and not inside(checkout, output),
            "separate canonical output")
    require(not output.exists() and not output.is_symlink(), "fresh output only")
    selection, expected = repository_pins(checkout)
    original_before = {}
    for relative, pin in expected.items():
        _, found = stable(checkout / relative)
        require(found == pin, "canonical source differs: " + relative)
        original_before[relative] = found
    driver_raw, driver_identity = stable(Path(__file__).resolve())
    os.umask(0o077)
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    base = output / "linux-bitmap-onto-v1-source-r1"
    base.mkdir(mode=0o700)
    stage = base / "HeptaKernel"
    stage.mkdir(mode=0o700)
    original_after_copy = {}
    for relative, pin in expected.items():
        raw, found = stable(checkout / relative)
        require(found == pin, "source changed before copy: " + relative)
        target = stage / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("xb") as stream:
            require(stream.write(raw) == len(raw), "complete source copy")
        target.chmod(pin["mode"])
        require(stable(target)[1] == pin, "staged source identity: " + relative)
        original_after_copy[relative] = found
    require(original_before == original_after_copy == expected
            and inventory(stage) == expected, "exact complete isolated source tree")
    del selection["runtime_binding"]
    selection["schema"] = "heptakernel.bitmap-onto-source-selection.v1"
    selection["base"] = str(base)
    selection["root"] = str(stage)
    selection["execution_scope"] = (
        "Fresh repository invocation of the unchanged Onto20 suite with explicit "
        "onto-source-correctness-v1 (524288 instructions/65536 blocks). "
        "Original-performance remains 65536/8192 and BLOCKED; no native or default-runtime qualification.")
    inputs = {"schema": "heptakernel.linux-bitmap-onto-v1-source-inputs.v1",
              "root": str(stage), "files": expected}
    review, preparation = base / "review-r1", base / "preparation-r1"
    review.mkdir(mode=0o700)
    preparation.mkdir(mode=0o700)
    selection_path = review / "selection.json"
    inputs_path = preparation / "inputs.json"
    selection_identity = write_json(selection_path, selection)
    inputs_identity = write_json(inputs_path, inputs)
    run = base / "source-controls-r1"
    write_json(output / "entry.json", {
        "schema": "heptakernel.repository-onto-source-entry.v1",
        "state": "PREPARED_NOT_YET_RUN", "argv": sys.argv, "cwd": str(Path.cwd()),
        "checkout": str(checkout), "isolated_source": str(stage), "output": str(run),
        "launcher": driver_identity, "auditor_parent_git": ENTRY_PARENT_AUDITOR_GIT,
        "core_final_git": ENTRY_CORE_FINAL_GIT, "source_manifest_git": ENTRY_SOURCE_MANIFEST_GIT,
        "selection_template_git": ENTRY_SELECTION_TEMPLATE_GIT,
        "source_inputs_before": original_before, "source_inputs_after_copy": original_after_copy,
        "source_inputs": 78, "selection": selection_identity, "inputs": inputs_identity,
        "explicit_profile": args.profile,
        "source_correctness_profile": selection["explicit_source_correctness_profile"],
        "original_performance_contract": selection["original_performance_contract"],
        "source_tests_planned": 20, "future_process_requests_created": 0,
        "result_authority": "linux-bitmap-onto-v1-source-r1/source-controls-r1/report.json",
        "scope": "Fresh source interpreter checks only; no compiler, native, guest or performance qualification."
    })
    sys.argv = [str(Path(__file__).resolve()), "--selection", str(selection_path),
                "--selection-sha256", selection_identity["sha256"],
                "--inputs", str(inputs_path), "--inputs-sha256", inputs_identity["sha256"],
                "--output", str(run)]
    return main()


if __name__ == "__main__":
    raise SystemExit(repository_entry())
