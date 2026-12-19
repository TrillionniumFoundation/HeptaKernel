#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Consume pinned selector projections in a partial lexical inventory.

No Makefile, shell macro, old inventory module, compiler or native subject is
executed. Undefined selector variables remain literal, unresolved operands.
The existing 21-directory matrix is read and preserved, never overwritten.
"""
from __future__ import annotations

import argparse
import ast
import base64
from collections import Counter, deque
import hashlib
import json
from pathlib import Path
import posixpath
import re
import stat
import types

LINUX_COMMIT = "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
LINUX_ROOT = "d07c331ebf5acbde9ebf9caea9eac6e33b07ad77"
SELECTOR_PATH = "tools/linux_kbuild_arch_profiles.py"
SELECTOR_ID = {"bytes": 30114,
    "sha256": "c6a1aa1e2c8b6d8bd9a3bafb48e218fb946863500a1b7491d45416b4a2afd15a",
    "git_blob": "f4008ea029e638f73c838c160b2ed9e5286863e9"}
RESOLVER_PATH = "tools/linux_kconfig_include_targets.py"
RESOLVER_ID = {"bytes": 10750,
    "sha256": "c3544eba8104ec5bf27e41cdc0a468028ace0bac6c472860dd0228d3fd5334ba",
    "git_blob": "b68e09abb2b491e4a1770a1979173ec16876e2b1"}
ARCHES = ("alpha", "arc", "arm", "arm64", "csky", "hexagon", "loongarch",
          "m68k", "microblaze", "mips", "nios2", "openrisc", "parisc",
          "powerpc", "riscv", "s390", "sh", "sparc", "um", "x86", "xtensa")
MAX_PROFILES = 32
MAX_PATHS = 150000
MAX_DIRECTORIES = 20000
MAX_EDGES = 10000
MAX_LINE_BYTES = 65536
MAX_OUTPUT_BYTES = 128 * 1024 * 1024
INPUT_CAPS = {
    "report.json": 1024 * 1024,
    "source-paths.jsonl": 64 * 1024 * 1024,
    "directory-objects.jsonl": 8 * 1024 * 1024,
    "kconfig-source-edges.jsonl": 8 * 1024 * 1024,
    "kconfig-literal-targets.jsonl": 8 * 1024 * 1024,
    "kconfig-literal-targets-report.json": 1024 * 1024,
    "kconfig-arch-matrix-memberships.jsonl": 64 * 1024 * 1024,
    "kconfig-arch-matrix-union.jsonl": 16 * 1024 * 1024,
    "kconfig-arch-matrix-report.json": 1024 * 1024,
}
OID = re.compile(r"[0-9a-f]{40}\Z")
SAFE_ID = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}\Z")
SAFE_TOKEN = re.compile(r"[A-Za-z0-9_.-]{1,128}\Z")
VAR = re.compile(rb"\$\((SRCARCH|HEADER_ARCH)\)|\$\{(SRCARCH|HEADER_ARCH)\}|\$(SRCARCH|HEADER_ARCH)\b")
DYNAMIC = b"$*?[]\\"
KINDS = {"source", "rsource", "osource", "orsource"}
CONTEXTS = {"DIRECTIVE_LEXICAL_CANDIDATE", "HELP_TEXT_LEXICAL_ONLY",
            "UNRESOLVED_PHYSICAL_CONTINUATION", "UNRESOLVED_MIXED_HELP_INDENTATION"}


class InventoryProfileError(ValueError):
    pass


def require(condition, message):
    if not condition:
        raise InventoryProfileError(message)


def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode("ascii")
                                     + b"\0" + raw).hexdigest()}


def check_identity(raw, expected, label):
    observed = identity(raw)
    require(observed == expected, "whole identity: " + label)
    return observed


def regular_read(path, cap):
    path = Path(path).absolute()
    cursor = Path(path.anchor)
    for part in path.parts[1:]:
        cursor /= part
        info = cursor.lstat()
        require(not stat.S_ISLNK(info.st_mode), "input symlink")
        if cursor != path:
            require(stat.S_ISDIR(info.st_mode), "input ancestor")
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode) and before.st_size <= cap,
            "input regular file and budget")
    with path.open("rb") as stream:
        raw = stream.read(cap + 1)
    after = path.lstat()
    fields = ("st_dev", "st_ino", "st_size", "st_mtime_ns", "st_ctime_ns")
    require(all(getattr(before, f) == getattr(after, f) for f in fields)
            and len(raw) == before.st_size and len(raw) <= cap,
            "input changed or exceeded budget")
    return raw


def no_duplicate_pairs(pairs):
    out = {}
    for key, value in pairs:
        require(key not in out, "duplicate JSON key")
        out[key] = value
    return out


def json_value(raw):
    def bad_constant(value):
        raise InventoryProfileError("nonfinite JSON constant: " + value)
    return json.loads(raw.decode("utf-8", errors="strict"),
                      object_pairs_hook=no_duplicate_pairs,
                      parse_constant=bad_constant)


def json_bytes(value):
    return (json.dumps(value, ensure_ascii=True, sort_keys=True,
                       separators=(",", ":")) + "\n").encode("ascii")


def rows(raw, cap):
    require(not raw or raw.endswith(b"\n"), "truncated JSONL")
    lines = raw.split(b"\n")[:-1] if raw else []
    require(len(lines) <= cap and all(0 < len(line) <= MAX_LINE_BYTES
                                     for line in lines), "JSONL row budget")
    result = [json_value(line) for line in lines]
    require(all(isinstance(row, dict) for row in result), "JSONL object rows")
    return result


def encode(value):
    return base64.b64encode(value).decode("ascii")


def decode(value):
    require(isinstance(value, str), "base64 text")
    decoded = base64.b64decode(value, validate=True)
    require(encode(decoded) == value, "canonical base64")
    return decoded


def path_rows(raw, maximum, directory=False):
    result, previous = {}, None
    for row in rows(raw, maximum):
        path = decode(row["path_b64"])
        require(path and len(path) <= 4096 and b"\0" not in path
                and all(part not in (b"", b".", b"..") for part in path.split(b"/"))
                and (previous is None or previous < path), "ordered safe Git byte path")
        previous = path
        try:
            display = path.decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            display = None
        require(row.get("path") == display and OID.fullmatch(row.get("oid", "")),
                "path display or object identity")
        kinds = {"040000": "tree"} if directory else {
            "100644": "blob", "100755": "blob", "120000": "blob", "160000": "commit"}
        require(row.get("mode") in kinds and row.get("type") == kinds[row["mode"]],
                "Git mode/type")
        if not directory:
            require((row["type"] == "commit" and row.get("size") is None)
                    or (row["type"] == "blob" and type(row.get("size")) is int
                        and row["size"] >= 0), "Git entry size")
        result[path] = row
    return result


def verify_tree(paths, directories, expected_root):
    require(OID.fullmatch(expected_root) is not None, "expected root identity")
    expected = {b"": expected_root, **{p: row["oid"] for p, row in directories.items()}}
    children = {p: [] for p in expected}
    require(not set(paths).intersection(directories), "file/directory collision")
    for is_directory, group in ((False, paths), (True, directories)):
        for path, row in group.items():
            parent, _, name = path.rpartition(b"/")
            require(parent in children, "missing parent Git directory")
            mode = b"40000" if is_directory else row["mode"].encode("ascii")
            key = name + (b"/" if is_directory else b"")
            children[parent].append((key, mode, name, row["oid"]))
    for path in sorted(children, key=lambda p: (p.count(b"/"), p), reverse=True):
        payload = b"".join(mode + b" " + name + b"\0" + bytes.fromhex(oid)
                           for _, mode, name, oid in sorted(children[path]))
        actual = hashlib.sha1(b"tree " + str(len(payload)).encode("ascii")
                              + b"\0" + payload).hexdigest()
        require(actual == expected[path], "complete Git tree reconstruction")
    return len(children)


def literal_target(parent: bytes, kind: str, operand: bytes, paths: dict):
    """Pure byte-path projection; no environmental or filesystem resolution."""
    if not operand or b"\0" in operand:
        return "UNRESOLVED_LITERAL_SYNTAX", None, None
    if operand[:1] == b'"':
        if len(operand) < 3 or operand[-1:] != b'"':
            return "UNRESOLVED_LITERAL_SYNTAX", None, None
        target = operand[1:-1]
    elif operand[:1] == b"'":
        return "UNRESOLVED_LITERAL_SYNTAX", None, None
    else:
        target = operand
    if (not target or any(x in target for x in (b'"', b"'", b"#"))
            or any(x in target for x in (b" ", b"\t", b"\r", b"\n"))):
        return "UNRESOLVED_LITERAL_SYNTAX", None, None
    if any(byte in DYNAMIC for byte in target):
        return "UNRESOLVED_VARIABLE_GLOB_OR_ESCAPE", None, None
    # Kconfig source/osource are relative to srctree; rsource/orsource to
    # directory of the current source. Never follow absolute or parent escapes.
    if target.startswith(b"/"):
        return "OUTSIDE_TRACKED_TREE", None, None
    anchor = posixpath.dirname(parent) if kind in ("rsource", "orsource") else b""
    resolved = posixpath.normpath(posixpath.join(anchor, target))
    if resolved in (b".", b"..") or resolved.startswith(b"../"):
        return "OUTSIDE_TRACKED_TREE", None, None
    hit = paths.get(resolved)
    if hit is None:
        return ("OPTIONAL_UNTRACKED_LITERAL" if kind in ("osource", "orsource")
                else "REQUIRED_UNTRACKED_LITERAL"), resolved, None
    return ("TRACKED_REGULAR_LITERAL" if hit["mode"] in ("100644", "100755")
            and hit["type"] == "blob" else "TRACKED_NONREGULAR_LITERAL"), resolved, hit


def function_text(raw, name):
    source = raw.decode("utf-8", errors="strict")
    found = [node for node in ast.parse(source).body
             if isinstance(node, ast.FunctionDef) and node.name == name]
    require(len(found) == 1, "unique source function")
    node = found[0]
    return "".join(source.splitlines(keepends=True)[node.lineno-1:node.end_lineno]).encode("utf-8")


def load_selector(repo):
    repo = Path(repo).absolute()
    source = regular_read(repo / SELECTOR_PATH, SELECTOR_ID["bytes"])
    check_identity(source, SELECTOR_ID, "new selector")
    original = regular_read(repo / RESOLVER_PATH, RESOLVER_ID["bytes"])
    check_identity(original, RESOLVER_ID, "old resolver source used only as data")
    current = regular_read(Path(__file__), 65536)
    body = function_text(original, "literal_target")
    require(body == function_text(current, "literal_target"), "complete pure resolver body")
    module = types.ModuleType("_hepta_fixed_kbuild_selector")
    module.__file__ = str(repo / SELECTOR_PATH)
    exec(compile(source, module.__file__, "exec", dont_inherit=True, optimize=0), module.__dict__)
    bundle = module.load_sources(repo)
    require(tuple(bundle["manifest"]["arch_directories"]) == ARCHES, "fixed architecture set")
    return module, bundle, {"selector": SELECTOR_ID, "resolver_source": RESOLVER_ID,
        "complete_copied_pure_function": identity(body),
        "old_module_imported": False, "old_build_or_CLI_called": False,
        "consumer_source": identity(current)}


def checked_edges(raw, source_raw, paths):
    original = rows(source_raw, MAX_EDGES)
    enriched = rows(raw, MAX_EDGES)
    require(len(original) == len(enriched), "complete literal edge set")
    seen = set()
    for source, row in zip(original, enriched):
        require(all(row.get(key) == value for key, value in source.items()),
                "original edge fields retained")
        path = decode(row["path_b64"])
        require(path in paths and paths[path]["mode"] in ("100644", "100755")
                and paths[path]["oid"] == row["blob_oid"], "source edge Git identity")
        require(type(row["line"]) is int and 0 < row["line"] <= 1000000
                and row["kind"] in KINDS and row["source_context"] in CONTEXTS,
                "edge kind, line and lexical context")
        key = (path, row["line"])
        require(key not in seen, "duplicate source edge")
        seen.add(key)
        operand = decode(row["operand_b64"])
        require(len(operand) <= 16384, "operand budget")
        status, target, hit = literal_target(path, row["kind"], operand, paths)
        require(row["resolution"] == status
                and row["target_path_b64"] == (encode(target) if target is not None else None)
                and row["target_oid"] == (hit["oid"] if hit is not None else None)
                and row["target_mode"] == (hit["mode"] if hit is not None else None),
                "original literal resolution")
    return enriched


def check_legacy_matrix(report, membership_raw, union_raw, paths, base, literal_sha):
    require(report["schema"] == "heptakernel.linux-kconfig-arch-matrix.v1"
            and report["status"] == "PARTIAL_LEXICAL_ARCH_ROOT_REACHABILITY_NOT_EVALUATED"
            and report["inventory_complete"] is False and report["full_rewrite_complete"] is False
            and report["linux_commit"] == base["linux_commit"]
            and report["linux_root_tree"] == base["linux_root_tree"]
            and report["source_paths_sha256"] == base["source_paths_sha256"]
            and report["source_literal_sha256"] == literal_sha,
            "legacy matrix source contract")
    require(report["membership_sha256"] == hashlib.sha256(membership_raw).hexdigest()
            and report["union_sha256"] == hashlib.sha256(union_raw).hexdigest(),
            "legacy complete output hashes")
    require([p["arch_profile"] for p in report["profiles"]] == list(ARCHES),
            "legacy 21 directory order")
    by_arch = {arch: set() for arch in ARCHES}
    by_path = {}
    members = rows(membership_raw, MAX_PATHS * len(ARCHES))
    for row in members:
        arch, path = row["arch_profile"], decode(row["path_b64"])
        require(arch in by_arch and path in paths
                and paths[path]["mode"] in ("100644", "100755")
                and row["oid"] == paths[path]["oid"]
                and type(row["depth"]) is int and row["depth"] >= 0
                and path not in by_arch[arch], "legacy membership relation")
        by_arch[arch].add(path)
        by_path.setdefault(path, []).append(arch)
    union = rows(union_raw, MAX_PATHS)
    require(len(union) == len(by_path), "legacy union size")
    for row in union:
        path = decode(row["path_b64"])
        require(path in by_path and row["arch_profiles"] == by_path.pop(path)
                and row["oid"] == paths[path]["oid"], "legacy union membership")
    require(not by_path and all(b"Kconfig" in selected for selected in by_arch.values()),
            "legacy complete union and roots")
    counts = report["counts"]
    require(counts["architecture_profiles"] == len(ARCHES)
            and counts["membership_rows"] == len(members)
            and counts["union_reachable_files"] == len(union)
            and counts["intersection_reachable_files"] == len(set.intersection(*by_arch.values()))
            and all(p["reachable_files"] == len(by_arch[p["arch_profile"]])
                    and p["lexical_edges"] == base["counts"]["kconfig_source_edges"]
                    for p in report["profiles"]), "legacy matrix counts")
    return {"status": "UNCHANGED_21_DIRECTORY_LEXICAL_MATRIX_CHECKED_AS_DATA",
            "counts": counts, "recomputed": False,
            "profile_origin": "SYNTHETIC_DIRECTORY_LABELS_NOT_KBUILD_ENVIRONMENT"}


def source_tree_counts(base, trees, paths, directories):
    """Check reported counts without inventing an absent historical field."""
    counts = base.get("counts")
    require(isinstance(counts, dict), "tree ledger counts object")
    for key, observed in (("tracked_paths", paths), ("directory_tree_objects", directories)):
        require(type(counts.get(key)) is int and counts[key] == observed,
                "tree ledger counts: " + key)
    present = "git_tree_objects_verified" in base
    reported = base.get("git_tree_objects_verified")
    if present:
        require(type(reported) is int and reported == trees,
                "reported tree verification count")
    return {"field": "git_tree_objects_verified", "present": present,
            "reported_value": reported,
            "comparison": ("MATCHES_INDEPENDENT_RECONSTRUCTION" if present
                           else "MISSING_IN_ORIGINAL_REPORT"),
            "independent_reconstructed_tree_objects": trees,
            "independent_reconstructed_tracked_paths": paths,
            "independent_reconstructed_directory_objects": directories}


def validate_inventory(raw, expected_root=LINUX_ROOT):
    require(set(raw) == set(INPUT_CAPS), "exact inventory inputs")
    for path, content in raw.items():
        require(isinstance(content, bytes) and len(content) <= INPUT_CAPS[path],
                "complete inventory byte budget")
    base = json_value(raw["report.json"])
    literal = json_value(raw["kconfig-literal-targets-report.json"])
    require(base["schema"] == "heptakernel.pinned-linux-tree-inventory.v1"
            and base["status"] == "PARTIAL_SOURCE_INVENTORY_NOT_LINUX_IMPLEMENTATION"
            and base["linux_commit"] == LINUX_COMMIT and base["linux_root_tree"] == expected_root
            and base["inventory_complete"] is False and base["linux_full_rewrite_complete"] is False,
            "base inventory scope")
    require(literal["schema"] == "heptakernel.linux-kconfig-literal-targets.v1"
            and literal["status"] == "PARTIAL_LITERAL_TARGETS_NOT_ACTIVE_KCONFIG_GRAPH"
            and literal["linux_commit"] == LINUX_COMMIT and literal["linux_root_tree"] == expected_root
            and literal["inventory_complete"] is False and literal["full_rewrite_complete"] is False,
            "literal inventory scope")
    for name, field in (("source-paths.jsonl", "source_paths_sha256"),
                        ("directory-objects.jsonl", "directory_objects_sha256"),
                        ("kconfig-source-edges.jsonl", "kconfig_source_edges_sha256")):
        require(hashlib.sha256(raw[name]).hexdigest() == base[field], "inventory digest: " + name)
    require(literal["upstream_paths_sha256"] == base["source_paths_sha256"]
            and literal["upstream_edges_sha256"] == base["kconfig_source_edges_sha256"]
            and literal["source_sha256"] == hashlib.sha256(raw["kconfig-literal-targets.jsonl"]).hexdigest(),
            "literal upstream ledger bindings")
    paths = path_rows(raw["source-paths.jsonl"], MAX_PATHS)
    directories = path_rows(raw["directory-objects.jsonl"], MAX_DIRECTORIES, directory=True)
    trees = verify_tree(paths, directories, expected_root)
    reported_tree_counts = source_tree_counts(base, trees, len(paths), len(directories))
    edges = checked_edges(raw["kconfig-literal-targets.jsonl"], raw["kconfig-source-edges.jsonl"], paths)
    require(len(edges) == base["counts"]["kconfig_source_edges"]
            == literal["counts"]["all_lexical_edges"], "edge ledger counts")
    legacy = check_legacy_matrix(json_value(raw["kconfig-arch-matrix-report.json"]),
        raw["kconfig-arch-matrix-memberships.jsonl"], raw["kconfig-arch-matrix-union.jsonl"],
        paths, base, literal["source_sha256"])
    require(b"Kconfig" in paths and paths[b"Kconfig"]["mode"] in ("100644", "100755"),
            "tracked regular root Kconfig")
    return {"paths": paths, "edges": edges, "legacy": legacy,
            "verified_tree_objects": trees, "linux_root_tree": expected_root,
            "source_report_tree_counts": reported_tree_counts,
            "inputs": {name: identity(content) for name, content in raw.items()},
            "source_line_content_rechecked": False,
            "source_context_provenance": "PRESERVED_EXISTING_LITERAL_INVENTORY_NOT_REPARSED"}


def partial_expand(operand, values):
    changed, unresolved_variables = set(), set()
    def replace(match):
        name = next(group for group in match.groups() if group is not None).decode("ascii")
        value = values[name]
        if value["state"] == "known" and isinstance(value["value"], str) and SAFE_TOKEN.fullmatch(value["value"]):
            changed.add(name)
            return value["value"].encode("ascii")
        unresolved_variables.add(name)
        return match.group(0)
    expanded = VAR.sub(replace, operand)
    return expanded, sorted(changed), sorted(unresolved_variables)


def project_inventory(inventory, profile):
    require(profile["status"] == "PARTIAL_PINNED_KBUILD_SELECTOR_PROJECTION_NOT_EVALUATED_KCONFIG"
            and profile["linux_commit"] == LINUX_COMMIT
            and profile["full_Make_evaluated"] is False and profile["full_Kconfig_evaluated"] is False
            and profile["activated_config"] is False and profile["inventory_complete"] is False,
            "partial source profile contract")
    values = {name: profile["direct_architecture_selector_projection"][name]
              for name in ("SRCARCH", "HEADER_ARCH")}
    paths, edges = inventory["paths"], inventory["edges"]
    enriched, by_source = [], {}
    for index, row in enumerate(edges):
        parent = decode(row["path_b64"])
        expanded, changed, unknown = partial_expand(decode(row["operand_b64"]), values)
        status, target, hit = literal_target(parent, row["kind"], expanded, paths)
        new = {**row, "selector_operand_b64": encode(expanded),
               "selector_substituted_variables": changed,
               "selector_unresolved_variables": unknown,
               "selector_resolution": status,
               "selector_target_path_b64": encode(target) if target is not None else None,
               "selector_target_oid": hit["oid"] if hit is not None else None}
        enriched.append(new)
        by_source.setdefault(parent, []).append(index)
    admitted = profile["selected_architecture_makefile"] is not None
    seen = {b"Kconfig": (0, None, None)} if admitted else {}
    pending = deque(seen)
    while pending:
        parent = pending.popleft()
        for index in by_source.get(parent, []):
            row = enriched[index]
            if (row["source_context"] != "DIRECTIVE_LEXICAL_CANDIDATE"
                    or row["selector_resolution"] != "TRACKED_REGULAR_LITERAL"):
                continue
            target = decode(row["selector_target_path_b64"])
            if target not in seen:
                seen[target] = (seen[parent][0] + 1, parent, row["line"])
                pending.append(target)
    counts = Counter()
    for row in enriched:
        parent = decode(row["path_b64"])
        route = ("ARCH_SELECTOR_NOT_ADMITTED" if not admitted else
                 "SOURCE_NOT_REACHED" if parent not in seen else
                 "NON_DIRECTIVE_CONTEXT" if row["source_context"] != "DIRECTIVE_LEXICAL_CANDIDATE" else
                 "FOLLOWED_TRACKED_FILE" if row["selector_resolution"] == "TRACKED_REGULAR_LITERAL" else
                 "REACHED_UNRESOLVED_OR_UNFOLLOWABLE")
        row["selector_root_route"] = route
        row["selector_root_parent_depth"] = seen[parent][0] if parent in seen else None
        counts[route] += 1
    files = [{"path_b64": encode(path), "oid": paths[path]["oid"], "depth": item[0],
              "first_parent_b64": encode(item[1]) if item[1] is not None else None,
              "first_parent_line": item[2]} for path, item in sorted(seen.items())]
    require(sum(counts.values()) == len(edges) and len(files) <= len(paths), "complete projected rows")
    return enriched, files, {"status": "PARTIAL_SOURCE_SELECTOR_LEXICAL_TRAVERSAL_NOT_ACTIVE_KCONFIG",
        "selector_bindings": values, "architecture_source_selected": admitted,
        "counts": {**dict(sorted(counts.items())), "all_lexical_edges": len(edges),
                   "reachable_regular_files": len(files)},
        "undefined_or_unresolved_values_defaulted": False,
        "source_line_content_rechecked": False, "full_Make_evaluated": False,
        "full_Kconfig_evaluated": False, "activated_config": False,
        "inventory_complete": False, "full_rewrite_complete": False}


def request_batch(raw):
    require(len(raw) <= 65536, "request batch budget")
    document = json_value(raw)
    require(set(document) == {"schema", "host_input_scope", "profiles"}
            and document["schema"] == "heptakernel.linux-kbuild-inventory-requests.v1"
            and document["host_input_scope"] == "EXPLICIT_FIXTURE_DATA_NOT_OBSERVED_HOST",
            "request batch scope")
    records = document["profiles"]
    require(isinstance(records, list) and 0 < len(records) <= MAX_PROFILES, "profile bound")
    used = set()
    for record in records:
        require(set(record) == {"id", "request"} and isinstance(record["id"], str)
                and SAFE_ID.fullmatch(record["id"]) and record["id"] not in used,
                "unique safe profile identity")
        used.add(record["id"])
    return document


def run(repo, inventory_path, requests_path, output_path):
    repo, inventory_path = Path(repo).absolute(), Path(inventory_path).absolute()
    output_path = Path(output_path).absolute()
    require(not output_path.exists(), "output must not exist")
    selector, bundle, source_relation = load_selector(repo)
    request_raw = regular_read(requests_path, 65536)
    requests = request_batch(request_raw)
    raw = {name: regular_read(inventory_path / name, cap) for name, cap in INPUT_CAPS.items()}
    inventory = validate_inventory(raw)
    output_path.mkdir(parents=True, exist_ok=False)
    written, summaries, total = [], [], 0
    def write(name, data):
        nonlocal total
        total += len(data)
        require(total <= MAX_OUTPUT_BYTES, "aggregate output byte limit")
        target = output_path / name
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("xb") as stream:
            stream.write(data)
        require(regular_read(target, len(data)) == data, "output complete readback")
        row = {"path": name, **identity(data)}
        written.append(row)
        return row
    for record in requests["profiles"]:
        profile = selector.derive(bundle, record["request"])
        edges, files, summary = project_inventory(inventory, profile)
        prefix = record["id"] + "/"
        inputs = write(prefix + "selector.json", json_bytes(profile))
        edge_receipt = write(prefix + "edges.jsonl", b"".join(json_bytes(row) for row in edges))
        file_receipt = write(prefix + "files.jsonl", b"".join(json_bytes(row) for row in files))
        summary.update({"id": record["id"], "selector": inputs,
                        "edges": edge_receipt, "files": file_receipt})
        summaries.append(summary)
    for name, content in raw.items():
        require(regular_read(inventory_path / name, INPUT_CAPS[name]) == content,
                "existing inventory bytes changed")
    require(regular_read(requests_path, 65536) == request_raw, "requests changed")
    fixed_readback = selector.verify_inputs(bundle)
    check_identity(regular_read(repo / SELECTOR_PATH, SELECTOR_ID["bytes"]), SELECTOR_ID, "selector reread")
    check_identity(regular_read(repo / RESOLVER_PATH, RESOLVER_ID["bytes"]), RESOLVER_ID, "resolver reread")
    check_identity(regular_read(Path(__file__), 65536), source_relation["consumer_source"], "consumer reread")
    report = {"schema": "heptakernel.linux-kbuild-inventory-consumer.v1",
        "status": "PARTIAL_EXPLICIT_SELECTOR_INVENTORY_CONSUMED_NOT_EVALUATED_KCONFIG",
        "linux_commit": LINUX_COMMIT, "linux_root_tree": LINUX_ROOT,
        "requests": identity(request_raw), "host_input_scope": requests["host_input_scope"],
        "source_relation": source_relation, "fixed_source_readback": fixed_readback,
        "inventory_inputs": inventory["inputs"], "legacy_matrix": inventory["legacy"],
        "legacy_matrix_bytes_unchanged": True, "all_input_bytes_reread_equal": True,
        "verified_tree_objects": inventory["verified_tree_objects"],
        "source_report_tree_counts": inventory["source_report_tree_counts"],
        "profiles": summaries, "profile_count": len(summaries),
        "output_files_before_report": list(written), "output_bytes_before_report": total,
        "source_line_content_rechecked": False,
        "source_context_provenance": inventory["source_context_provenance"],
        "limitations": ["Source selectors retain final-invocation premises and unresolved include effects.",
            "Only known nonempty SRCARCH/HEADER_ARCH values are substituted; undefined values are retained literally.",
            "Inherited lexical contexts and source lines were not independently replayed from Git blob contents here.",
            "Possible lexical reachability is not configuration activation or complete dependency closure."],
        "make_calls": 0, "shell_macro_calls": 0, "compiler_calls": 0, "native_calls": 0,
        "old_inventory_CLI_or_build_calls": 0, "full_Make_evaluated": False,
        "full_Kconfig_evaluated": False, "activated_config": False,
        "inventory_complete": False, "full_rewrite_complete": False}
    write("report.json", json_bytes(report))
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", required=True, type=Path)
    parser.add_argument("--inventory", required=True, type=Path)
    parser.add_argument("--requests", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    report = run(args.repo, args.inventory, args.requests, args.output)
    print(json.dumps({"status": report["status"], "profiles": report["profile_count"],
                      "legacy_matrix_bytes_unchanged": True,
                      "full_Kconfig_evaluated": False, "native_calls": 0}, sort_keys=True))


if __name__ == "__main__":
    main()
