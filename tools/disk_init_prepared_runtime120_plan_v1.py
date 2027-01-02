#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""New, explicit source recipes for the prepared 120-object runtime.

Only HIA source authoring and data checks live here. No old ELF is a compiler
input. This does not reconstruct the six lost historical Python builders.
"""
from __future__ import annotations
from collections import Counter
import hashlib
import importlib
import json
from pathlib import Path
import re
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit("Prepared source planning requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
SCHEMA = "heptakernel.prepared-runtime120-source-plan.v1"
MANIFEST = ROOT / "compatibility/disk-init-prepared-runtime120-source-plan-v1.json"
TYPES = {"u64": 1, "usize": 2, "u32": 3, "u8": 4, "bool": 5,
         "readbuf": 6, "mutbuf": 7, "u16": 10}
EFFECTS = {"alloc": 1, "read": 2, "write": 4, "trap": 8, "privilege": 16, "atomic": 32}
PROFILE_NAMES = {
    "link-views": "views", "subviews": "subviews", "disjoint": "disjoint",
    "kernel-tlb": "kernel", "syscall": "capture",
    "user-frame": "user-frame", "irq-user": "irq",
    "vmviews": "vm-views", "userviews": "user-views", "bootcall": "bootcall",
    "timercall": "timercall", "panoncall": "panoncall",
}
PROFILES = {"hepta.hia.program." + name + ".v1": value for name, value in PROFILE_NAMES.items()}
METADATA = {"views": (".hia.abi", 1), "subviews": (".hia.abi", 1),
            "disjoint": (".hia.abi", 1), "vm-views": (".hia.vabi", 3),
            "user-views": (".hia.uabi", 4), "bootcall": (".hia.babi", 6),
            "timercall": (".hia.tabi", 10), "panoncall": (".hia.pabi", 11)}
RENAMED_METADATA = {
    96: ".hia.anon_config", 97: ".hia.paging_config",
    98: ".hia.memory_commit", 99: ".hia.user_entry",
    116: ".hia.uabi.umask_runtime109_v1",
    117: ".hia.abi.umask_runtime109_boot_v1",
    118: ".hia.abi.umask_runtime109_frame_v1",
    119: ".hia.abi.umask_runtime109_owner_v1",
}
MODULES = {"provider": "build_hia_vfs_linked_io",
           "exec": "ext2_vfs_disk_exec_build_support",
           "boot-provider": "disk_init_memory_build_support",
           "pmm-provider": "disk_init_pmm_build_support",
           "arena-terminal": "disk_init_resource_layout",
           "user-frame": "bootstrap_hia_user_frame",
           "snapshot": "build_hia_virtio_snapshot",
           "brk-scalar": "disk_init_brk_prepare_v1_build_support"}


def require(value, message):
    if not value:
        raise ValueError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()


def pairs(items):
    value = {}
    for key, item in items:
        require(key not in value, "Duplicate JSON key: " + key)
        value[key] = item
    return value


def read_json(path):
    def constant(value): raise ValueError("Nonfinite JSON number: " + value)
    return json.loads(Path(path).read_bytes(), object_pairs_hook=pairs, parse_constant=constant)


def identity(path):
    path = Path(path)
    require(path.is_file() and not path.is_symlink(), "Need ordinary file: " + str(path))
    raw = path.read_bytes()
    return dict(path=str(path.resolve()), bytes=len(raw), sha256=sha(raw))


def relative_path(value):
    p = Path(value)
    require(type(value) is str and not p.is_absolute() and p.parts and
            ".." not in p.parts and p.as_posix() == value, "Noncanonical source path")
    return ROOT / p


def module(name):
    value = importlib.import_module(name)
    require(Path(value.__file__).resolve().is_relative_to(ROOT), "Foreign source recipe module")
    return value


def source_for(recipe):
    require(type(recipe) is dict and recipe.get("method") in
            {"direct", "terminal", *MODULES}, "Unknown source recipe")
    kind = recipe["method"]; inputs = set(); rename = recipe.get("rename")
    def read(path):
        p = relative_path(path); inputs.add(p)
        return p.read_bytes()
    if kind in ("direct", "terminal"):
        raw = read(recipe["source"])
        require((kind == "terminal") == (rename is not None), "Bad direct/terminal recipe")
    elif kind == "provider":
        raw = module(MODULES[kind]).provider_source(read(recipe["source"]),
                    recipe["symbol"], recipe.get("suffix", ""))
    elif kind in ("exec", "boot-provider"):
        owner = module(MODULES[kind]); name = recipe["name"]
        p = owner.PROVIDERS[name]; inputs.add(p)
        raw = owner.adapted_source(name, p.read_bytes())
    elif kind == "brk-scalar":
        owner = module(MODULES[kind])
        inputs.update(p for p in owner.source_paths() if p.suffix != ".py")
        raw = owner.compile_inputs("correct")["scalar"]
    elif kind == "pmm-provider":
        owner = module(MODULES[kind]); name = recipe["name"]
        inputs.add(owner.PROVIDERS[name][0]); raw = owner.adapted_source(name)
    elif kind == "arena-terminal":
        owner = module(MODULES[kind])
        inputs.update(owner.terminal_source_paths(owner.ARENA_PROFILE))
        inputs.update(owner.source_paths())
        raw = owner.terminal_source(recipe["name"], owner.ARENA_PROFILE)
    elif kind == "user-frame":
        overlay = module(MODULES[kind]).load_overlay()
        inputs.add(Path(overlay.__file__).resolve()); raw = overlay.program()
        if isinstance(raw, str): raw = raw.encode()
    elif kind == "snapshot":
        arena = module("disk_init_resource_layout")
        inputs.update(arena.terminal_source_paths(arena.ARENA_PROFILE))
        inputs.update(arena.source_paths())
        raw = module(MODULES[kind]).compose_source(
            arena.terminal_source("snapshot", arena.ARENA_PROFILE),
            arena.terminal_source("snapshot_driver", arena.ARENA_PROFILE))
    require(type(raw) is bytes and raw.endswith(b"\n"), "Incomplete authored HIA source")
    if kind in MODULES: inputs.add(Path(module(MODULES[kind]).__file__).resolve())
    return raw, rename, sorted(inputs)


def declarations(raw, rename=None):
    text = raw.decode("ascii"); header = text.splitlines()[0].split()
    require(len(header) == 3 and header[0] == "hia-asm.v1" and header[2] == "selfhost_elf",
            "Only HIA relocatable source is allowed")
    require(header[1] in PROFILES, "Unknown source profile: " + header[1])
    profile = PROFILES[header[1]]
    declared = re.findall(r"^exports\(([^\n]*)\)$", text, re.M)
    require(len(declared) == 1, "One export declaration required")
    names = declared[0].split(",")
    require(len(names) == len(set(names)) and all(re.fullmatch(r"[A-Za-z_]\w*", n) for n in names),
            "Invalid or duplicate export")
    pattern = r"^(fn|import) ([A-Za-z_]\w*)\(([^)]*)\) -> \(([^)]*)\) effects\(([^)]*)\)"
    declarations = {}
    for kind, name, arguments, result, effects in re.findall(pattern, text, re.M):
        require((kind, name) not in declarations, "Duplicate HIA declaration")
        declarations[kind, name] = (arguments, result, effects)
    imports = [name for kind, name in declarations if kind == "import"]
    require(set(names) <= {name for kind, name in declarations if kind == "fn"},
            "Export has no declaration")
    calls = Counter(re.findall(r'\bcall\([^\n]*?\)\s*\{\s*"function"\s*:\s*"([^"]+)"\s*\}', text))
    require(all(("fn", name) in declarations or name in imports for name in calls),
            "Call lacks a source declaration")
    if rename is not None:
        require(names == ["f0"] and not imports and profile not in METADATA,
                "Terminal rename must be an internally closed f0 object")
    else:
        require(profile in METADATA, "Terminal lacks an explicit public rename")
    section, contract = METADATA.get(profile, (None, None))
    records = []
    for kind, name in [("fn", n) for n in names] + [("import", n) for n in imports]:
        arguments, result, effects = declarations[kind, name]
        types = [] if not arguments else [p.split(":")[-1].strip() for p in arguments.split(",")]
        require(all(t in TYPES for t in types) and (not result or result in TYPES),
                "Unsupported public ABI type")
        effects = [] if not effects else effects.split(",")
        require(len(effects) == len(set(effects)) and all(e in EFFECTS for e in effects),
                "Bad public effects")
        records.append(dict(name=rename if kind == "fn" and rename else name,
            kind=2 if kind == "fn" else 1, parameters=[TYPES[t] for t in types],
            result=TYPES[result] if result else 0, effects=sum(EFFECTS[e] for e in effects),
            calls=calls[name] if kind == "import" else 0, contract=contract))
    return dict(profile=header[1], compiler_profile=profile, metadata_section=section,
                contract=contract, exports=[rename] if rename else names, records=records,
                external_call_sites=sum(r["calls"] for r in records))


def source_row(index, recipe):
    raw, rename, inputs = source_for(recipe)
    row = dict(index=index, recipe=recipe, source_bytes=len(raw), source_sha256=sha(raw),
               source_inputs={p.relative_to(ROOT).as_posix(): {"bytes": p.stat().st_size,
                              "sha256": sha(p.read_bytes())} for p in inputs},
               renamed_export=rename, **declarations(raw, rename))
    row["image_metadata_section"] = RENAMED_METADATA.get(index, row["metadata_section"])
    return row


def graph(rows):
    require(len(rows) == 120 and [r["index"] for r in rows] == list(range(120)),
            "Missing, reordered or duplicated object recipe")
    owners = {}
    for row in rows:
        require(row["exports"] and len(set(row["exports"])) == len(row["exports"]), "Bad export inventory")
        for name in row["exports"]:
            require(name not in owners, "Multiple native owners: " + name)
            owners[name] = row["index"]
    ordinary = {r["index"] for r in rows if r["metadata_section"] == ".hia.abi"}
    dependencies = {i: set() for i in ordinary}; edges = []
    for row in rows:
        for record in row["records"]:
            if record["kind"] != 1: continue
            name = record["name"]; require(name in owners, "Absent native provider: " + name)
            target = owners[name]
            if row["index"] in ordinary:
                require(target in ordinary, "Ordinary graph imports a privileged provider")
                dependencies[row["index"]].add(target)
            edges.append(dict(caller=row["index"], provider=target, name=name, calls=record["calls"]))
    require(len(ordinary) == 93 and sum(r["metadata_section"] is None for r in rows) == 19,
            "Prepared 93 ordinary / 19 terminal / 8 special classification changed")
    require({n for n, i in owners.items() if i == 112} == {
        "native_disk_init_vm_frame", "native_disk_init_prepared_shared_anon_init_v1",
        "native_disk_init_prepared_shared_anon_syscall_v1", "native_disk_init_prepared_brk_syscall_v1"},
        "Complete prepared frame custody changed")
    require(not {"native_disk_init_anon_start", "native_disk_init_anon_init",
                 "native_disk_init_anon_syscall"} & set(owners), "Obsolete coordinator remains")
    def closure(index, trail=()):
        require(index not in trail, "Cycle in ordinary native dependencies")
        result = {index}
        for other in dependencies[index]: result.update(closure(other, trail + (index,)))
        return result
    closures = [closure(i) for i in sorted(ordinary)]
    maximal = {tuple(sorted(c)) for c in closures if not any(c < other for other in closures)}
    groups = []
    for value in sorted(maximal, key=lambda x: (-len(x), x)):
        require(len(value) <= 32, "Transitive graph exceeds original 32-object native gate")
        fitting = [(len(set(g) | set(value)), i) for i, g in enumerate(groups)
                   if len(set(g) | set(value)) <= 32]
        if fitting:
            _, i = min(fitting); groups[i] = sorted(set(groups[i]) | set(value))
        else:
            groups.append(list(value))
    groups.sort(key=lambda x: (-len(x), x))
    require(set().union(*(set(g) for g in groups)) == ordinary, "Ordinary coverage incomplete")
    for g in groups:
        require(1 <= len(g) <= 32 and len(set(g)) == len(g), "Invalid admission group")
        require(all(dependencies[i] <= set(g) for i in g), "Open admission graph")
    return dict(object_count=120, ordinary_objects=93, terminal_objects=19, special_objects=8,
                public_export_count=len(owners), exports=owners, import_edges=edges,
                external_call_sites=sum(e["calls"] for e in edges), ordinary_admission_groups=groups,
                mixed_profile_native_gate=False, privileged_objects_in_ordinary_gates=0)


def build_plan():
    reviewed = read_json(MANIFEST)
    require(reviewed["schema"] == SCHEMA and len(reviewed["objects"]) == 120, "Wrong source-plan schema")
    rows = [source_row(i, row["recipe"]) for i, row in enumerate(reviewed["objects"])]
    require(rows == reviewed["objects"], "HIA recipe, body, source input or ABI identity changed")
    current = graph(rows)
    require(current == reviewed["graph"], "Prepared native source graph changed")
    return reviewed


def source_paths():
    """A deterministic local Python closure plus explicit recipe/data inputs."""
    from hia_python_imports import local_import_closure
    roots = {Path(__file__).resolve()}
    for name in MODULES.values(): roots.add(Path(module(name).__file__).resolve())
    paths = local_import_closure(ROOT, roots) | roots | {MANIFEST}
    plan = build_plan()
    for row in plan["objects"]:
        paths.update(relative_path(name) for name in row["source_inputs"])
    return paths
