#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Native same-object poll0 dispatcher qualification; no boot/default claim.

Use the original 23-object VFS builder and its original qualified tools.
All observations use independent literal complete-owner fixtures.
"""
from __future__ import annotations
import argparse, copy, ctypes as C, fcntl, gzip, io, json, os, platform
import signal, shutil, struct, subprocess, sys, time, traceback
from collections import Counter
from pathlib import Path
if not __debug__ or sys.flags.optimize:
    raise SystemExit("Dispatcher qualification requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import author_x86_vfs_poll_zero_v1 as author
import build_hia_linux_vfs_dispatch as builder
import build_hia_vfs_linked_io as strict_build
import x86_vfs_poll_zero_v1_dispatch_cases as cases
import x86_vfs_poll_zero_v1_dispatch_adapter as adapter
import hia_primitives_native as native
import linux_ucs2_v1_native_support as transport
import linux_ucs2_v1_replay_audit as audit
import runtime_build_processes as processes
from hia_link_scalar_support import elf
from hia_link_views_support import abi_records, bundle
from hia_object_snapshot import ALL_SEALS
identity, save, strict = transport.identity, transport.save, transport.strict
require, sha = transport.require, transport.sha
SCHEMA = "heptakernel.x86-vfs-poll-zero-dispatch-native.v1"
ENTRY = "native_linux_vfs_dispatch"
SIGNALS = (signal.SIGINT, signal.SIGTERM)
SUBVIEWS_REPORT_SHA = "b62feb8b25f051b1043987c8c046ae2cd849f2d95a8e943ae429b2f31d2af083"
ORIGINAL = (24999, "0e071e8b6bd18c86141df76ac9543ce178fed96fb295acebb47f9581dc434bbc",
            "f353cd7c91e2a376de177b3787416d5c3fcfa7d2")
CANDIDATE = (46951, "20cdbd86c1fad38ff01b334cf6677acdfe33b1900e46e8886f0052414a580d98",
             "0995ecdad841107b4f1ab7f003ea6b360c37a9ac")
PINNED = {
 "src/x86_vfs_poll_zero_v1.hepta": (21085, "6345678a7c021d350c8d10f487fece603eb3d2196e47888cd224a5f8fceeb2b7"),
 "src/x86_linux_vfs_dispatch.hepta": CANDIDATE[:2],
 "tools/build_hia_linux_vfs_dispatch.py": (20347, "4c7b0727f88cef3c9919bf8dc41be5dccaa36d72f29551cac46b47bee6afc5d7"),
 "tests/x86_vfs_poll_zero_v1_dispatch_cases.py": (14170, "beedaba48fe4d50fd190be15dd0dbb87e21622c73b2fafb4383af171157f7b3e"),
 "tests/x86_vfs_poll_zero_v1_dispatch_adapter.py": (11186, "0cc717e605daacee7f40e5ae249b33815545c46b4ac0757c049f0d23cb5bbad1")}
PROFILE_FILES = ("report.json", "compiler-seed", "compiler", "compiler-rebuilt-1",
                 "compiler-rebuilt-2", "candidate/candidate-seed.hepta",
                 "candidate/candidate-self.hepta")

def exact(left, right):
    return adapter.same(left, right)

def event(stream, row):
    stream.write(json.dumps(row, sort_keys=True, allow_nan=False) + "\n")
    stream.flush()

def fixed_bytes(path, pin):
    raw = Path(path).read_bytes()
    require(len(raw) == pin[0] and sha(raw) == pin[1], "Fixed source differs: " + str(path))
    if len(pin) == 3:
        import hashlib
        require(hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest() == pin[2],
                "Fixed Git object identity differs")
    return raw

def original_router_source():
    """Exact reversible source recovery, followed by the immutable Git preimage."""
    candidate = fixed_bytes(ROOT / author.DISPATCHER, CANDIDATE).decode()
    leaf = fixed_bytes(ROOT / author.SOURCE, PINNED[author.SOURCE]).decode()
    body = leaf.split("\n", 2)[2]
    require(candidate.endswith(body), "Missing exact internal poll functions")
    source = candidate[:-len(body)]
    for old, new in ((author.ROUTE_BLOCKS + author.ROUTE_ANCHOR, author.ROUTE_ANCHOR),
                     (author.ROUTE_NEW, author.ROUTE_OLD)):
        require(source.count(old) == 1, "Ambiguous original router inverse")
        source = source.replace(old, new, 1)
    raw = source.encode()
    require(author.match(raw, author.PINS["dispatcher_before"]), "Original router identity mismatch")
    require((len(raw), sha(raw), author.identity(raw)["git_blob"]) == ORIGINAL,
            "Original router is not the fixed published preimage")
    return raw

def check_source():
    for name, pin in PINNED.items():
        fixed_bytes(ROOT / name, pin)
    require(cases.CANDIDATE_DISPATCHER_GIT_BLOB == CANDIDATE[2] and
            cases.ORIGINAL_DISPATCHER_GIT_BLOB == ORIGINAL[2], "Literal fixture source pins differ")
    original = original_router_source()
    return {"status": "EXACT_SAME_OBJECT_SOURCES_BOUND",
            "candidate": identity(ROOT / author.DISPATCHER),
            "original": {"bytes": len(original), "sha256": sha(original), "git_blob": ORIGINAL[2]},
            "new_author_calls": 0, "new_VM_calls": 0, "new_compilers": 0,
            "new_targets": 0, "added_default_objects": 0, "default_runtime_adopted": False}

# Original provider binding() functions read these immutable helper bodies as
# data. Only their existing ordinary VFS adaptations enter compilation; none
# of their separate privilege/exec-image campaigns or author programs is run.
PASSIVE_PROVIDER_SOURCES = (
    "src/vfs_open_owner.hepta", "src/vfs_open_existing_path.hepta",
    "src/vfs_exec_image.hepta", "src/vfs_fd_flags_sidecar.hepta",
    "src/vfs_fd_route.hepta", "src/x86_vfs_scalar_syscalls.hepta",
    "src/x86_vfs_fcntl_syscalls.hepta", "src/x86_vfs_lifecycle_syscalls.hepta",
    "src/x86_vfs_io_syscalls.hepta", "src/x86_guest_io_admit.hepta",
    "src/x86_guest_pio_admit.hepta")

def source_paths():
    paths = set(author.source_paths(ROOT)) | {
        Path(__file__).resolve(), Path(adapter.__file__).resolve(), Path(cases.__file__).resolve(),
        Path(builder.__file__).resolve(), Path(native.__file__).resolve(), Path(processes.__file__).resolve(),
        ROOT / "tests/test_x86_vfs_poll_zero_v1_dispatch_contract.py",
        ROOT / "docs/native-x86-vfs-poll-zero-dispatch-v1.md", native.stack.POLICY,
        *builder.prelink_input_paths(), *builder.vectors.source_paths(),
        *builder.positional_vectors.source_paths(), *builder.positional_vectors2.source_paths(),
        *(path for path, _ in builder.ADAPTERS.values()),
        *(module.SOURCE for module, _ in builder.PROVIDERS.values()),
        strict_build.SOURCE, *(p for p, _ in strict_build.PROVIDERS.values()),
        *(ROOT / name for name in PASSIVE_PROVIDER_SOURCES),
        *ROOT.glob("compatibility/*toolchain-lock.json")}
    closed = sorted(transport.local_imports(paths))
    require(all(p.is_file() and p.resolve().is_relative_to(ROOT) for p in closed),
            "Incomplete production source dependency closure")
    return closed

def inputs():
    return {str(p.relative_to(ROOT)): {**identity(p), "mode": p.stat().st_mode & 0o777}
            for p in source_paths()}

def snapshot(output, frozen):
    for name, row in frozen.items():
        source = ROOT / name
        raw = source.read_bytes()
        require(len(raw) == row["bytes"] and sha(raw) == row["sha256"], "Input changed before snapshot")
        target = output / "source-inputs" / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(raw); target.chmod(row["mode"])

def verify_sources(output, frozen):
    require(exact(frozen, inputs()), "Complete production source closure changed")
    for name, row in frozen.items():
        path = output / "source-inputs" / name
        require(path.read_bytes() == (ROOT / name).read_bytes() and
                path.stat().st_mode & 0o777 == row["mode"], "Snapshot bytes/mode differ: " + name)

def artifacts(output):
    return {str(path.relative_to(output)): {**identity(path), "mode": path.stat().st_mode & 0o777}
            for path in sorted(output.rglob("*"))
            if path.is_file() and path != output / "report.json"}

def tools_snapshot(core, views, subviews, disjoint):
    directories = {name: Path(value).resolve() for name, value in
                   (("views", views), ("subviews", subviews), ("disjoint", disjoint))}
    qualifications = {
        "views": strict_build.bootstrap.validate_compiler(directories["views"]),
        "subviews": builder.subviews.validate_compiler(directories["subviews"]),
        "disjoint": builder.disjoint.validate_compiler(directories["disjoint"])}
    require(sha((directories["subviews"] / "report.json").read_bytes()) == SUBVIEWS_REPORT_SHA,
            "Use the exact restored 2026-12-28 subviews report, not another qualification")
    core = Path(core).resolve()
    require(sha(core.read_bytes()) == strict((ROOT / "compatibility/hia-toolchain-lock.json").read_bytes())["compiler_sha256"],
            "Core compiler pin differs")
    profiles = {name: {member: {**identity(directory / member),
                               "mode": (directory / member).stat().st_mode & 0o777}
                       for member in PROFILE_FILES} for name, directory in directories.items()}
    external = {"python": identity(sys.executable), "core": identity(core)}
    for name in ("ld", "nm", "objdump"):
        found = shutil.which(name)
        require(found is not None, "Missing existing tool: " + name)
        external[name] = identity(found)
    return {"directories": {k: str(v) for k, v in directories.items()},
            "qualifications": qualifications, "profiles": profiles, "external": external}

def verify_tools(saved):
    current = tools_snapshot(saved["external"]["core"]["path"], saved["directories"]["views"],
                             saved["directories"]["subviews"], saved["directories"]["disjoint"])
    require(exact(current, saved), "Qualified assets, reports, or current tool identities changed")

def runtime_identity():
    require(sys.platform == "linux" and platform.machine().lower() in ("x86_64", "amd64"),
            "Linux x86-64 required")
    require(sys.byteorder == "little" and all(C.sizeof(t) == 8 for t in
            (C.c_void_p, C.c_size_t, C.c_ulong, C.c_uint64)), "Exact little-endian LP64 required")
    return {"python": identity(sys.executable), "version": sys.version, "platform": sys.platform,
            "machine": platform.machine(), "byteorder": sys.byteorder,
            "pointer_bytes": 8, "size_t_bytes": 8, "result_bytes": 8}

def compile_inventory(output, tools):
    """Exact source inputs and paths for both real compiles of all 28 objects."""
    candidate = output / "candidate"
    rows = []
    def add(directory, name, source, profile, exported):
        rows.append({"directory": directory, "name": name, "source": source,
                     "compiler": Path(tools["directories"][profile]) / "compiler-rebuilt-2",
                     "exported": exported, "profile": profile})
    add(candidate / "io-providers", "router", strict_build.SOURCE.read_bytes(), "views", strict_build.EXPORT)
    for name, (path, symbol) in strict_build.PROVIDERS.items():
        add(candidate / "io-providers", name, strict_build.provider_source(path.read_bytes(), symbol),
            "views", symbol)
    for name, (module, symbol) in builder.PROVIDERS.items():
        add(candidate, name, strict_build.provider_source(module.SOURCE.read_bytes(), symbol), "views", symbol)
    for name, (path, symbol) in builder.ADAPTERS.items():
        add(candidate, name, path.read_bytes(), "subviews", symbol)
    for module, folder in ((builder.vectors, "iovec-providers"),
                           (builder.positional_vectors, "preadv-providers"),
                           (builder.positional_vectors2, "preadv2-providers")):
        add(candidate / folder, "adapter", module.SOURCE.read_bytes(), "disjoint", module.EXPORT)
        for name, (path, symbol) in module.PROVIDERS.items():
            public = getattr(module, "PROVIDER_EXPORTS", {}).get(name, symbol)
            require(public.startswith(symbol), "Unexpected versioned provider export")
            source = strict_build.provider_source(path.read_bytes(), symbol, public[len(symbol):])
            add(candidate / folder, name, source, "views", public)
    add(candidate, "unified-router", fixed_bytes(ROOT / author.DISPATCHER, CANDIDATE), "subviews", ENTRY)
    add(output / "original-router-control", "original-router", original_router_source(), "subviews", ENTRY)
    require(len(rows) == 28, "Exact independent compilation inventory changed")
    return rows

def verify_compilation(item):
    directory, name, source = item["directory"], item["name"], item["source"]
    path = directory / (name + ".o")
    raw = path.read_bytes()
    require((directory / (name + ".hepta")).read_bytes() == source, "Compiled source bytes differ")
    for index in range(2):
        require((directory / (name + ".compile-" + str(index) + ".stdout")).read_bytes() == raw,
                "Both actual compiler outputs must equal the selected object")
        require((directory / (name + ".compile-" + str(index) + ".stderr")).read_bytes() == b"",
                "Successful compiler stderr must be retained and empty")
    parsed = elf(raw)
    require(raw[:7] == b"\x7fELF\x02\x01\x01" and struct.unpack_from("<HHI", raw, 16) == (1, 62, 1),
            "Original compiler must produce x86-64 ET_REL")
    public = [r for r in abi_records(path) if r["kind"] == 2]
    require(len(public) == 1 and public[0]["name"] == item["exported"], "Wrong native object export")
    require(all(r["contract"] == 1 and r["register_words"] <= 6 for r in abi_records(path)),
            "Original six-word ABI contract failed")
    require(len(parsed["sections"][".text"]["data"]) > 0, "Empty compiled object text")
    return {"path": str(path), "source_sha256": sha(source), "object_sha256": sha(raw),
            "text_sha256": sha(parsed["sections"][".text"]["data"]),
            "text_bytes": len(parsed["sections"][".text"]["data"]),
            "compiler_sha256": sha(item["compiler"].read_bytes()),
            "empty_PATH_identical_compiles": 2, "abi": abi_records(path)}

def compiled_rows(candidate, control):
    rows = {}
    def add(row):
        require(row["path"] not in rows, "Duplicated independent compiled record")
        rows[row["path"]] = row
    for row in candidate["io_provider_build"]["objects"].values():
        add(row)
    for name in (*builder.PROVIDERS, *builder.ADAPTERS, "router"):
        add(candidate["objects"][name])
    for key in ("iovec_provider_build", "preadv_provider_build", "preadv2_provider_build"):
        for row in candidate[key]["objects"].values():
            add(row)
    add(control["router"])
    require(len(rows) == 28, "Missing independently compiled source records")
    return rows

def selected_paths(output):
    candidate = output / "candidate"
    result = [candidate / "io-providers" / (name + ".o")
              for name in ("router", "sequential", "positional")]
    result += [candidate / (name + ".o") for name in builder.PROVIDERS]
    result += [candidate / (name + ".o") for name in builder.ADAPTERS]
    result += [candidate / "iovec-providers" / (name + ".o")
               for name in ("adapter", "owner", "iovec", "ram")]
    result += [candidate / "preadv-providers" / (name + ".o") for name in ("adapter", "ram")]
    result += [candidate / "preadv2-providers" / (name + ".o") for name in ("adapter", "owner")]
    result += [candidate / "unified-router.o"]
    require(len(result) == 23 and len(set(result)) == 23, "Wrong selected object inventory")
    return result

def verify_reused(candidate, output):
    directory = output / "candidate"
    contracts = (
        ("preadv_reused_providers", "owner", "iovec-providers", "preadv-providers"),
        ("preadv_reused_providers", "iovec", "iovec-providers", "preadv-providers"),
        ("preadv2_reused_providers", "iovec", "iovec-providers", "preadv2-providers"),
        ("preadv2_reused_providers", "ram", "preadv-providers", "preadv2-providers"))
    expected = {}
    for key, name, old_folder, new_folder in contracts:
        old = directory / old_folder / (name + ".o")
        new = directory / new_folder / (name + ".o")
        require(old.read_bytes() == new.read_bytes(), "Independently compiled reused provider differs")
        expected.setdefault(key, {})[name] = {
            "linked_path": str(old), "independently_compiled_path": str(new),
            "object_sha256": sha(old.read_bytes()), "exact_object_bytes_equal": True}
    for key, rows in expected.items():
        require(exact(candidate[key], rows), "Reused provider receipt differs")

def verify_linked(path, objects, exported):
    """Replay original observe_generic's complete declared-rel32 text binding."""
    raw = Path(path).read_bytes()
    require(raw[:7] == b"\x7fELF\x02\x01\x01" and struct.unpack_from("<HHI", raw, 16) == (3, 62, 1),
            "Original linked image is not x86-64 ET_DYN")
    final = elf(raw)
    require(".rela.dyn" not in final["sections"] and ".rela.plt" not in final["sections"],
            "Original closed-link dynamic relocation gate changed")
    text = final["sections"][".text"]
    require(text["type"] == 1 and text["flags"] == 6 and text["size"] == len(text["data"]) > 0,
            "Invalid complete linked text")
    expected_public = set()
    bindings, spans = [], []
    for path in objects:
        source = Path(path).read_bytes()
        parsed = elf(source)
        records = abi_records(path)
        expected_public.update(row["name"] for row in records if row["kind"] == 2)
        entries = [(name, row) for name, row in parsed["symbols"].items()
                   if row["info"] == 18 and row["section"] == parsed["sections"][".text"]["index"]]
        require(len(entries) == 1, "Each admitted source object must have one native export")
        name, entry = entries[0]
        require(name in final["symbols"], "Missing linked export")
        base = final["symbols"][name]["value"] - entry["value"]
        expected = bytearray(parsed["sections"][".text"]["data"])
        relocs = []
        section = parsed["sections"][".rela.text"]
        require(section["size"] % 24 == 0, "Malformed declared relocation table")
        for at in range(0, section["size"], 24):
            offset, info, addend = struct.unpack_from("<QQq", section["data"], at)
            target_name = parsed["records"][info >> 32]["name"]
            target = final["symbols"][target_name]["value"]
            require(info & 0xffffffff == 4 and addend == -4 and
                    1 <= offset and offset + 4 <= len(expected) and
                    expected[offset - 1] == 0xe8 and expected[offset:offset + 4] == bytes(4),
                    "Original declared rel32 call gate failed")
            displacement = target + addend - (base + offset)
            require(-(1 << 31) <= displacement < 1 << 31, "Out-of-range rel32 displacement")
            struct.pack_into("<i", expected, offset, displacement)
            relocs.append({"offset": offset, "symbol": target_name, "displacement": displacement})
        start = base - text["address"]
        require(0 <= start and start + len(expected) <= len(text["data"]) and
                text["data"][start:start + len(expected)] == bytes(expected),
                "Complete linked object text differs beyond declared relocations")
        require(all(start + len(expected) <= a or b <= start for a, b in spans),
                "Linked source text spans overlap")
        spans.append((start, start + len(expected)))
        bindings.append({"object_sha256": sha(source),
                         "original_text_sha256": sha(parsed["sections"][".text"]["data"]),
                         "linked_text_sha256": sha(bytes(expected)),
                         "only_declared_rel32_changed": True, "relocations": relocs})
    public = {name for name, row in final["symbols"].items()
              if row["info"] == 18 and row["section"] == text["index"]}
    require(public == expected_public and exported in public, "Exact linked public exports differ")
    require(not any(row["name"] and row["section"] == 0 for row in final["records"]),
            "Unresolved linked symbol")
    # The original VFS ld profile permits its own ELF metadata layout, including
    # .hash and concatenated .hia.abi. Do not substitute a single-leaf validator.
    return final, sorted(public), {"shared_sha256": sha(raw),
        "complete_loaded_text_unchanged": True, "bindings": bindings,
        "native_observations": [], "undefined_symbols": []}

def gate_specs(output):
    return (
        (output / "candidate/io-providers", ROOT / "src/hia_view_prelink.hepta", 3, 5, 2),
        (output / "candidate", builder.UNIFIED_GATE_SOURCE, 23, 53, 36),
        (output / "original-router-control", builder.UNIFIED_GATE_SOURCE, 23, 53, 36))

def verify_gate(directory, source, report, objects, core, *, unified):
    original = source.read_bytes()
    obj = (directory / "gate.o").read_bytes()
    shared = (directory / "gate.so").read_bytes()
    require((directory / "gate.hepta").read_bytes() == original and
            (directory / "gate.stdout").read_bytes() == obj and
            (directory / "gate.stderr").read_bytes() == b"", "Original core gate compiler capture differs")
    obj_text = elf(obj)["sections"][".text"]["data"]
    require(elf(shared)["sections"][".text"]["data"] == obj_text, "Original gate text changed during ld")
    expected_receipt = {"source_sha256": sha(original), "object_sha256": sha(obj),
        "loaded_complete_text_sha256": sha(obj_text), "loaded_complete_text_unchanged": True,
        "compiler_sha256": sha(Path(core).read_bytes()), "undefined_symbols": []}
    if unified:
        lock = strict(builder.UNIFIED_GATE_LOCK.read_bytes())
        expected_receipt.update(profile=lock["profile"], lock_sha256=sha(builder.UNIFIED_GATE_LOCK.read_bytes()),
            object_capacity=24, abi_record_capacity=1024, output_bytes=256, workspace_bytes=65536,
            original_16_object_gate_and_locks_unchanged=True)
        require(sha(obj) == lock["object_sha256"] and sha(obj_text) == lock["text_sha256"],
                "Qualified 24-object native gate pin differs")
    require(exact(report["native_gate"], expected_receipt), "Original native-gate receipt differs")
    payload = bundle([Path(p).read_bytes() for p in objects])
    answer = (directory / "gate-output.bin").read_bytes()
    workspace = (directory / "gate-workspace.bin").read_bytes()
    records = [row for path in objects for row in abi_records(path)]
    relocs = sum(elf(Path(p).read_bytes())["sections"][".rela.text"]["size"] // 24 for p in objects)
    require((directory / "bundle.bin").read_bytes() == payload and len(answer) == 256 and len(workspace) == 65536,
            "Original complete gate input/output/workspace differs")
    require(answer[:8] == b"HIALVO01" and struct.unpack_from("<3Q", answer, 8) == (len(objects), len(records), relocs),
            "Original gate object/ABI/relocation output differs")
    order = list(struct.unpack_from("<" + "Q" * len(objects), answer, 32))
    require(sorted(order) == list(range(len(objects))) and
            answer[32 + 8 * len(objects):] == bytes(256 - 32 - 8 * len(objects)),
            "Original gate order/tail differs")
    common = {"code": 0, "objects": len(objects), "records": len(records), "relocations": relocs,
              "order": order, "input_sha256": sha(payload), "output_sha256": sha(answer),
              "workspace_sha256": sha(workspace), "complete_readonly_input_unchanged": True,
              "immutable_link_inputs": True,
              "admitted_object_sha256": [sha(Path(p).read_bytes()) for p in objects],
              "linux_memfd_seals": ALL_SEALS}
    if unified:
        common.update(profile=expected_receipt["profile"], object_capacity=24,
                      output_bytes=256, selected_by_object_count=True)
    common["native_gate"] = expected_receipt
    require(exact(report, common), "Exact complete gate receipt differs")
    require(all(row["contract"] == 1 and row["register_words"] <= 6 for row in records),
            "Original ABI contract or physical word limit failed")

class BuildAudit:
    """Retain original subprocess.run outputs; observe real Popen/load attempts.

    The wrapper delegates to the original run exactly once with unchanged
    arguments. CompletedProcess does not expose PID, so none is fabricated.
    The enclosing build supervisor owns the process-group receipt.
    """
    def __init__(self, output, tools):
        self.output, self.tools = output, tools
        self.directory = output / "tool-processes"; self.directory.mkdir()
        self.stream = (output / "build-events.jsonl").open("x")
        self.original_run = subprocess.run
        self.active = self.completed = False
        self.current = None
        self.calls, self.events = [], []
        self.compiler_kinds = {tools["external"]["core"]["path"]: "core"}
        self.compiler_kinds.update({str(Path(directory) / "compiler-rebuilt-2"): name
                                   for name, directory in tools["directories"].items()})
    def __enter__(self):
        self.active = True; sys.addaudithook(self.observe)
        subprocess.run = self.run
        return self
    def observe(self, name, args):
        if not self.active: return
        if name == "subprocess.Popen":
            executable, argv, cwd, environment = args
            executable = os.fsdecode(executable)
            row = {"event": name, "index": len(self.events), "operation": self.current,
                   "executable": executable, "argv": list(map(os.fsdecode, argv)),
                   "cwd": None if cwd is None else os.fsdecode(cwd),
                   "environment": environment,
                   "compiler_profile": self.compiler_kinds.get(executable)}
        elif name == "ctypes.dlopen":
            row = {"event": name, "index": len(self.events), "operation": self.current, "path": args[0]}
        else: return
        event(self.stream, row); self.events.append(row)
    def run(self, *args, **kwargs):
        index = len(self.calls)
        require(self.current is None, "Nested original subprocess.run")
        directory = self.directory / str(index); directory.mkdir()
        argv = list(map(os.fsdecode, args[0] if args else kwargs["args"]))
        provided = kwargs.get("input")
        require(provided is None or type(provided) is bytes, "Original stdin must be bytes")
        row = {"index": index, "argv": argv,
               "cwd": None if kwargs.get("cwd") is None else str(kwargs["cwd"]),
               "environment": kwargs.get("env"), "timeout_seconds": kwargs.get("timeout"),
               "capture_output": kwargs.get("capture_output") is True,
               "check": kwargs.get("check", False), "pass_fds": list(kwargs.get("pass_fds", ())),
               "input": None, "returned": False, "exit": None, "stdout": None, "stderr": None,
               "error": None, "status": "PREPARING", "pid_observed": False}
        if provided is not None:
            (directory / "stdin.bin").write_bytes(provided); row["input"] = identity(directory / "stdin.bin")
        self.calls.append(row); save(directory / "process.json", row)
        began = time.monotonic_ns(); self.current = index
        result = None; failure = None
        try:
            result = self.original_run(*args, **kwargs)
            row.update(returned=True, exit=result.returncode)
            return result
        except BaseException as error:
            failure = error; row["error"] = repr(error); raise
        finally:
            self.current = None; row["elapsed_ns"] = time.monotonic_ns() - began
            capture_errors = []
            for channel in ("stdout", "stderr"):
                try:
                    data = getattr(result, channel, None) if result is not None else getattr(failure, channel, None)
                    if data is None and failure is not None and channel == "stdout":
                        data = getattr(failure, "output", None)
                    if data is not None:
                        require(type(data) is bytes, "Original capture is not bytes")
                        (directory / channel).write_bytes(data); row[channel] = identity(directory / channel)
                except BaseException as error:
                    capture_errors.append({"channel": channel, "error": repr(error)})
            row["capture_errors"] = capture_errors
            row["status"] = "PASS" if failure is None and row["returned"] and row["exit"] == 0 and not capture_errors else "FAIL"
            save(directory / "process.json", row)
            if capture_errors and failure is None:
                raise ValueError("Original process capture preservation failed: " + repr(capture_errors))
    def __exit__(self, kind, value, tb):
        subprocess.run = self.original_run
        self.active = False; self.completed = kind is None; self.stream.close()
    def receipt(self):
        attempts = [r for r in self.events if r["event"] == "subprocess.Popen"]
        compilers = [r for r in attempts if r["compiler_profile"] is not None]
        loads = [r for r in self.events if r["event"] == "ctypes.dlopen"]
        return {"scope_completed": self.completed, "active": self.active,
                "subprocess_attempts": len(attempts), "compiler_attempts": len(compilers),
                "compiler_profiles": dict(Counter(r["compiler_profile"] for r in compilers)),
                "dlopen_attempts": len(loads), "system_handle_attempts": sum(r["path"] is None for r in loads),
                "library_path_attempts": sum(r["path"] is not None for r in loads),
                "process_records": [identity(self.directory / str(i) / "process.json") for i in range(len(self.calls))],
                "journal": identity(self.output / "build-events.jsonl"),
                "original_subprocess_arguments_preserved": True,
                "returned_original_streams_retained": True, "internal_pid_claimed": False}

def expected_processes(output, tools):
    rows = []
    by_path = {(r["directory"], r["name"]): r for r in compile_inventory(output, tools)}
    def compile_item(directory, name):
        item = by_path[(directory, name)]
        for _ in range(2):
            rows.append({"kind": item["profile"], "argv": [str(item["compiler"])],
                         "input": item["source"], "timeout": 60, "environment": {"PATH": ""},
                         "stdout_path": directory / (name + ".compile-" + str(_) + ".stdout")})
    def gate_link(directory, gate_source, exported, count):
        rows.append({"kind": "core", "argv": [tools["external"]["core"]["path"]],
                     "input": gate_source.read_bytes(), "timeout": 30, "environment": {"PATH": ""},
                     "stdout_path": directory / "gate.stdout"})
        rows.append({"kind": "nm", "argv": ["nm", "-u", str(directory / "gate.o")], "timeout": 30})
        rows.append({"kind": "ld", "argv": ["ld", "-shared", "--no-undefined", "-Bsymbolic", "-z",
                     "noexecstack", "-o", str(directory / "gate.so"), str(directory / "gate.o")], "timeout": 30})
        rows.append({"kind": "nm", "argv": ["nm", "-u", str(directory / "gate.so")], "timeout": 30})
        rows.append({"kind": "ld-sealed", "argv_prefix": ["ld", "-shared", "--no-undefined", "-Bsymbolic",
                     "-z", "noexecstack", "-o", str(directory / "linked" / (exported + ".so"))],
                     "object_count": count, "timeout": 60})
        rows.append({"kind": "nm", "argv": ["nm", "-u", str(directory / "linked" / (exported + ".so"))], "timeout": 30})
    candidate = output / "candidate"
    for name in ("router", "sequential", "positional"): compile_item(candidate / "io-providers", name)
    gate_link(candidate / "io-providers", ROOT / "src/hia_view_prelink.hepta", strict_build.EXPORT, 3)
    for name in (*builder.PROVIDERS, *builder.ADAPTERS): compile_item(candidate, name)
    for folder in ("iovec-providers", "preadv-providers", "preadv2-providers"):
        for name in ("adapter", "owner", "iovec", "ram"): compile_item(candidate / folder, name)
    compile_item(candidate, "unified-router")
    gate_link(candidate, builder.UNIFIED_GATE_SOURCE, ENTRY, 23)
    control = output / "original-router-control"
    compile_item(control, "original-router")
    gate_link(control, builder.UNIFIED_GATE_SOURCE, ENTRY, 23)
    require(len(rows) == 74, "Original process plan differs")
    return rows

def verify_build_audit(output, report, tools):
    receipt = report["build_audit"]; transport.check_identity(receipt["journal"])
    events = [strict(line) for line in Path(receipt["journal"]["path"]).read_bytes().splitlines()]
    require(all(type(r["index"]) is int and r["index"] == i for i, r in enumerate(events)),
            "Actual build audit order/type differs")
    processes_seen = [r for r in events if r["event"] == "subprocess.Popen"]
    loads = [r for r in events if r["event"] == "ctypes.dlopen"]
    require(len(events) == len(processes_seen) + len(loads), "Unknown build audit event")
    plan = expected_processes(output, tools)
    require(len(processes_seen) == len(receipt["process_records"]) == len(plan) == 74,
            "Exact original process inventory differs")
    profile_counts = Counter()
    for index, (actual, declared, record) in enumerate(zip(processes_seen, plan, receipt["process_records"], strict=True)):
        transport.check_identity(record); row = strict(Path(record["path"]).read_bytes())
        require(Path(record["path"]) == output / "tool-processes" / str(index) / "process.json",
                "Original process record path differs")
        require(type(row["index"]) is int and row["index"] == index and exact(actual["operation"], index) and
                row["status"] == "PASS" and row["returned"] is True and type(row["exit"]) is int and
                row["exit"] == 0 and row["error"] is None and row["capture_errors"] == [] and
                row["pid_observed"] is False, "Original process was not a retained successful run")
        require(type(row["elapsed_ns"]) is int and row["elapsed_ns"] >= 0 and
                row["capture_output"] is True and row["cwd"] is None and actual["cwd"] is None,
                "Original process transport changed")
        argv = row["argv"]
        if declared["kind"] == "ld-sealed":
            prefix = declared["argv_prefix"]
            require(argv[:len(prefix)] == prefix and len(argv) == len(prefix) + declared["object_count"],
                    "Original sealed ld argv differs")
            descriptors = []
            for value in argv[len(prefix):]:
                require(type(value) is str and value.startswith("/proc/self/fd/") and
                        value.rsplit("/", 1)[1].isdecimal(), "ld reopened an unsealed filesystem object")
                descriptors.append(int(value.rsplit("/", 1)[1]))
            require(len(set(descriptors)) == len(descriptors) and exact(row["pass_fds"], descriptors),
                    "Original sealed descriptor inheritance differs")
            require(row["check"] is True, "Original sealed linker checking changed")
        else:
            require(exact(argv, declared["argv"]) and row["pass_fds"] == [] and row["check"] is False,
                    "Original tool argv or checking mode differs")
        require(exact(actual["argv"], argv) and actual["executable"] == argv[0] and
                exact(row["environment"], declared.get("environment")) and
                exact(actual["environment"], row["environment"]) and
                type(row["timeout_seconds"]) is int and row["timeout_seconds"] == declared["timeout"],
                "Actual subprocess audit and retained command disagree")
        expected_profile = declared["kind"] if declared["kind"] in ("core", "views", "subviews", "disjoint") else None
        require(actual["compiler_profile"] == expected_profile, "Actual compiler classification differs")
        if expected_profile is not None: profile_counts[expected_profile] += 1
        raw_input = declared.get("input")
        if raw_input is None:
            require(row["input"] is None, "Unexpected original tool stdin")
        else:
            transport.check_identity(row["input"])
            require(Path(row["input"]["path"]).read_bytes() == raw_input, "Original compiler stdin differs")
        for channel in ("stdout", "stderr"):
            require(type(row[channel]) is dict, "Missing complete original stream")
            transport.check_identity(row[channel])
        require(Path(row["stderr"]["path"]).read_bytes() == b"", "Successful original stderr was not empty")
        stdout = Path(row["stdout"]["path"]).read_bytes()
        if raw_input is None:
            require(stdout == b"", "Unexpected original linker/nm stdout")
        else:
            require(stdout[:4] == b"\x7fELF" and stdout == declared["stdout_path"].read_bytes(),
                    "Actual compiler output differs from original retained output")
    expected_loads = []
    for directory, _, _, _, _ in gate_specs(output):
        exported = strict_build.EXPORT if directory.name == "io-providers" else ENTRY
        expected_loads.extend([str(directory / "gate.so"), None, str(directory / "linked" / (exported + ".so"))])
    require([r["path"] for r in loads] == expected_loads and all(r["operation"] is None for r in loads),
            "Original gate/system/library load inventory differs")
    expected = {"scope_completed": True, "active": False, "subprocess_attempts": 74,
                "compiler_attempts": 59, "compiler_profiles": {"views":44, "subviews":6, "disjoint":6, "core":3},
                "dlopen_attempts": 9, "system_handle_attempts": 3, "library_path_attempts": 6,
                "process_records": receipt["process_records"], "journal": receipt["journal"],
                "original_subprocess_arguments_preserved": True,
                "returned_original_streams_retained": True, "internal_pid_claimed": False}
    require(exact(receipt, expected) and exact(dict(profile_counts), expected["compiler_profiles"]),
            "Exact audited compiler/load counts differ")

def bundle_metadata(linked, objects, exported, *, result_bits):
    parsed, publics, expected = verify_linked(linked["path"], objects, exported)
    expected.update(path=str(Path(linked["path"])), admitted_objects_match_linked_objects=True)
    if result_bits == 64: expected["ctypes_result_bits"] = 64
    require(exact(linked, expected), "Original complete linked-library receipt differs")
    return {"file": identity(linked["path"]), "text": {
                "bytes": len(parsed["sections"][".text"]["data"]),
                "sha256": sha(parsed["sections"][".text"]["data"])},
            "exports": publics, "object_paths": list(map(str, objects)),
            "entry": exported, "result_bits": result_bits}

def verify_original_reports(output, report, tools):
    transport.check_identity(report["candidate_report"]); transport.check_identity(report["control_report"])
    candidate = strict(Path(report["candidate_report"]["path"]).read_bytes())
    control = strict(Path(report["control_report"]["path"]).read_bytes())
    require(Path(report["candidate_report"]["path"]) == output / "candidate/report.json" and
            Path(report["control_report"]["path"]) == output / "original-router-control/report.json",
            "Original build report locations differ")
    require(candidate["schema"] == "heptakernel.native-linux-vfs-dispatch-build.v1" and
            candidate["status"] == "PASS" and candidate["production"] is True and
            candidate["router_control"] is False and candidate["symbol_suffix"] == "" and
            candidate["production_provider_bodies_unchanged"] is True and
            candidate["compiler_outputs_bound_to_sealed_link_inputs"] is True and
            candidate["all_source_and_tool_inputs_reread"] is True, "Original production build incomplete")
    require(candidate["exported"] == ENTRY and candidate["result_bits"] == 64 and
            candidate["poll_zero_timeout_only"] is True and candidate["poll_added_runtime_objects"] == 0 and
            candidate["poll_linux_rlimit_enforced"] is False and
            candidate["full_linux_acceptance"] == "HOLD" and candidate["native_guest_executions"] == 0,
            "Original builder scope changed")
    require(control["schema"] == SCHEMA + ".original-router-control-build" and
            control["status"] == "PASS" and control["original_source"] ==
            {"bytes": ORIGINAL[0], "sha256": ORIGINAL[1], "git_blob": ORIGINAL[2]},
            "Missing fixed original router control")
    require(exact(candidate["bootstrap_qualification"], tools["qualifications"]["subviews"]) and
            exact(candidate["disjoint_bootstrap_qualification"], tools["qualifications"]["disjoint"]),
            "Original qualification identity differs")
    original_reports = [candidate, candidate["io_provider_build"], candidate["iovec_provider_build"],
                        candidate["preadv_provider_build"], candidate["preadv2_provider_build"]]
    for saved in original_reports:
        require(saved["status"] == "PASS" and saved["production"] is True and
                saved["production_provider_bodies_unchanged"] is True, "Provider build/control changed")
        for name, digest in saved["source_inputs"].items():
            require(name in report["source_inputs"] and digest == sha((ROOT / name).read_bytes()),
                    "Unfrozen original provider input: " + name)
        for row in saved["tools"].values():
            require(row["sha256"] == sha(Path(row["path"]).read_bytes()), "Original tool changed")
    rows = compiled_rows(candidate, control); compiled = {}
    for item in compile_inventory(output, tools):
        verified = verify_compilation(item); saved = rows[verified["path"]]
        require(all(key in saved for key in verified) and
                exact({key: saved[key] for key in verified}, verified), "Original double-compile result differs")
        compiled[str(Path(verified["path"]).relative_to(output))] = verified
    require(exact(report["compiled_objects"], compiled), "Independent compiled input bindings differ")
    selected = selected_paths(output)
    require(exact(candidate["object_paths"], list(map(str, selected))), "Changed selected 23-object order")
    original_selected = selected[:-1] + [output / "original-router-control/original-router.o"]
    require(exact(control["object_paths"], list(map(str, original_selected))),
            "Original control must reuse exactly the first 22 objects")
    verify_reused(candidate, output)
    io = candidate["io_provider_build"]
    io_paths = [output / "candidate/io-providers" / (name + ".o")
                for name in ("router", "sequential", "positional")]
    require(exact(io["object_paths"], list(map(str, io_paths))), "Original IO object order differs")
    for directory, source, count, records, relocs in gate_specs(output):
        saved, paths = ((io, io_paths) if count == 3 else
                        (candidate, selected) if directory.name == "candidate" else
                        (control, original_selected))
        verify_gate(directory, source, saved["prelink"], paths,
                    tools["external"]["core"]["path"], unified=count == 23)
        require(exact([saved["prelink"][key] for key in ("objects", "records", "relocations")],
                      [count, records, relocs]), "Original object/record/relocation gate changed")
    bundle_metadata(io["linked"], io_paths, strict_build.EXPORT, result_bits=32)
    libraries = {
        "candidate": bundle_metadata(candidate["linked"], selected, ENTRY, result_bits=64),
        "original": bundle_metadata(control["linked"], original_selected, ENTRY, result_bits=64)}
    require(exact(report["libraries"], libraries), "Full linked library bindings differ")
    return libraries

def build(output, core, views, subviews, disjoint):
    audit.deny_subject_execution("poll-zero-dispatcher-build")
    output = Path(output).resolve(); output.mkdir(parents=True, exist_ok=False)
    frozen = inputs(); snapshot(output, frozen)
    report = {"schema": SCHEMA + ".build", "status": "BUILDING", "output": str(output),
              "source_inputs": frozen, "source_check": check_source(), "compiled_objects": {},
              "candidate_report": None, "control_report": None, "libraries": {},
              "compiler_attempts": 0, "prelink_calls": None,
              "prelink_count_scope": "three completed original gate receipts on success; unknown for a partial failure",
              "build_library_loads": 0, "build_system_handle_loads": 0,
              "fixture_calls": 0, "original_c_calls": 0, "guest_executions": 0,
              "default_runtime_adopted": False, "full_linux_acceptance": "HOLD"}
    observer = None; save(output / "report.json", report)
    try:
        tools = tools_snapshot(core, views, subviews, disjoint); report["tools"] = tools
        (output / "original-router-source.hepta").write_bytes(original_router_source())
        report["original_router_source"] = identity(output / "original-router-source.hepta")
        save(output / "report.json", report)
        observer = BuildAudit(output, tools)
        with observer:
            candidate = builder.build_bundle(Path(subviews) / "compiler-rebuilt-2",
                Path(views) / "compiler-rebuilt-2", core, output / "candidate",
                disjoint_compiler_dir=disjoint)
            report["candidate_report"] = identity(output / "candidate/report.json")
            control_dir = output / "original-router-control"; control_dir.mkdir()
            control = {"schema": SCHEMA + ".original-router-control-build", "status": "BUILDING",
                       "original_source": {"bytes": ORIGINAL[0], "sha256": ORIGINAL[1], "git_blob": ORIGINAL[2]},
                       "object_paths": [], "production": False, "target_calls": 0}
            save(control_dir / "report.json", control)
            try:
                row = strict_build.compile_twice(Path(subviews).resolve() / "compiler-rebuilt-2",
                    control_dir, "original-router", original_router_source())
                row["exported"] = ENTRY; control["router"] = row
                paths = [Path(p) for p in candidate["object_paths"][:-1]] + [Path(row["path"])]
                control["object_paths"] = list(map(str, paths))
                control.update(builder.admit_and_link(Path(core).resolve(), control_dir, paths, ENTRY,
                    expected_object_sha256=[sha(path.read_bytes()) for path in paths]))
                require(exact([control["prelink"][key] for key in ("objects", "records", "relocations")],
                              [23, 53, 36]), "Original router control gate differs")
                control["status"] = "PASS"
            except BaseException as error:
                control.update(status="FAIL", error=repr(error), traceback=traceback.format_exc()); raise
            finally:
                save(control_dir / "report.json", control)
            report["control_report"] = identity(control_dir / "report.json")
        report["build_audit"] = observer.receipt()
        report.update(compiler_attempts=observer.receipt()["compiler_attempts"],
                      prelink_calls=3, build_library_loads=6, build_system_handle_loads=3)
        for item in compile_inventory(output, tools):
            row = verify_compilation(item)
            report["compiled_objects"][str(Path(row["path"]).relative_to(output))] = row
        selected = selected_paths(output)
        report["libraries"] = {
            "candidate": bundle_metadata(candidate["linked"], selected, ENTRY, result_bits=64),
            "original": bundle_metadata(control["linked"],
                selected[:-1] + [output / "original-router-control/original-router.o"], ENTRY, result_bits=64)}
        report["decoder"] = native.trusted_decoder(); report["export_stacks"] = {}
        for name, row in report["libraries"].items():
            report["export_stacks"][name] = native.reconstruct_stack(elf(Path(row["file"]["path"]).read_bytes()),
                                                                    row["exports"], report["decoder"]["path"])
        verify_sources(output, frozen); verify_tools(tools)
        report.update(status="COMPILED", output_files=artifacts(output))
        save(output / "report.json", report); verify_build(output / "report.json")
    except BaseException as error:
        report.update(status="FAIL", error=repr(error), traceback=traceback.format_exc()); raise
    finally:
        if observer is not None:
            observed = observer.receipt(); report["build_audit"] = observed
            report["compiler_attempts"] = observed["compiler_attempts"]
            report["build_library_loads"] = observed["library_path_attempts"]
            report["build_system_handle_loads"] = observed["system_handle_attempts"]
        report["output_files"] = artifacts(output); save(output / "report.json", report)
    return report

def verify_build(path):
    path = Path(path).resolve(); report = strict(path.read_bytes()); output = Path(report["output"])
    require(path == output / "report.json" and report["schema"] == SCHEMA + ".build" and
            report["status"] == "COMPILED", "Incomplete dispatcher build")
    verify_sources(output, report["source_inputs"]); verify_tools(report["tools"])
    require(exact(report["source_check"], check_source()), "Same-object source binding changed")
    transport.check_identity(report["original_router_source"])
    require(Path(report["original_router_source"]["path"]) == output / "original-router-source.hepta" and
            Path(report["original_router_source"]["path"]).read_bytes() == original_router_source(),
            "Fixed original router control source changed")
    expected_counts = {"compiler_attempts":59, "prelink_calls":3, "build_library_loads":6,
                       "build_system_handle_loads":3, "fixture_calls":0, "original_c_calls":0,
                       "guest_executions":0, "default_runtime_adopted":False}
    require(exact({key: report[key] for key in expected_counts}, expected_counts) and
            report["full_linux_acceptance"] == "HOLD", "Build operation/scope counts differ")
    libraries = verify_original_reports(output, report, report["tools"])
    verify_build_audit(output, report, report["tools"])
    require(exact(report["decoder"], native.trusted_decoder()), "Static decoder identity changed")
    stacks = {name: native.reconstruct_stack(elf(Path(row["file"]["path"]).read_bytes()),
                                             row["exports"], report["decoder"]["path"])
              for name, row in libraries.items()}
    require(exact(report["export_stacks"], stacks), "Reconstructed complete-library stacks differ")
    require(exact(report["output_files"], artifacts(output)), "Complete build evidence inventory changed")
    return report

class LinkedLibrary:
    """Seal the original multi-object VFS image, retaining its own link profile."""
    def __init__(self, metadata):
        audit.deny_subject_execution("poll-zero-dispatcher-library-load")
        self.path = Path(metadata["file"]["path"]); self.raw = self.path.read_bytes()
        self.fd = None; self.library = None; self.functions = {}
        transport.check_identity(metadata["file"])
        parsed, exports, _ = verify_linked(self.path, metadata["object_paths"], ENTRY)
        require(exports == metadata["exports"], "Multi-object public export binding differs")
        self.text = parsed["sections"][".text"]["data"]
        try:
            self.fd = os.memfd_create("heptakernel-poll0-dispatch", os.MFD_ALLOW_SEALING | os.MFD_CLOEXEC)
            written = 0
            while written < len(self.raw):
                count = os.write(self.fd, self.raw[written:])
                require(count > 0, "Incomplete immutable library copy"); written += count
            fcntl.fcntl(self.fd, fcntl.F_ADD_SEALS, ALL_SEALS)
            self.sealed_path = "/proc/self/fd/" + str(self.fd)
            self.library = C.CDLL(self.sealed_path)
            function = getattr(self.library, ENTRY)
            function.argtypes, function.restype = adapter.ctypes_signature()
            self.functions[ENTRY] = function; adapter.verify_function(function)
            address = C.cast(function, C.c_void_p).value
            self.text_base = address - parsed["symbols"][ENTRY]["value"] + parsed["sections"][".text"]["address"]
            self.binding = {"file_bytes": len(self.raw), "file_sha256": sha(self.raw),
                            "text_bytes": len(self.text), "text_sha256": sha(self.text),
                            "seals": ALL_SEALS, "exports": exports,
                            "admitted_object_sha256": [sha(Path(p).read_bytes()) for p in metadata["object_paths"]],
                            "profile": "original-vfs-sealed-multi-object-link"}
            self.check()
        except BaseException:
            if self.fd is not None: os.close(self.fd); self.fd = None
            raise
    def check(self):
        require(self.fd is not None and self.path.read_bytes() == self.raw, "Original library changed")
        require(os.pread(self.fd, len(self.raw) + 1, 0) == self.raw and
                fcntl.fcntl(self.fd, fcntl.F_GET_SEALS) == ALL_SEALS, "Sealed image changed")
        require(C.string_at(self.text_base, len(self.text)) == self.text, "Complete loaded text changed")
        return copy.deepcopy(self.binding)
    def receipt(self):
        return {"file": identity(self.path), "sealed_path": self.sealed_path,
                "text_base": self.text_base, "binding": self.check(),
                "called_exports": [ENTRY], "bound_exports": list(self.binding["exports"])}
    def close(self):
        if self.fd is not None:
            try: self.check()
            finally: os.close(self.fd); self.fd = None

class LoadAttempts:
    def __init__(self, path):
        self.path = path; self.stream = path.open("x")
        self.active = self.completed = False; self.rows = []
    def __enter__(self):
        self.active = True; sys.addaudithook(self.observe); return self
    def observe(self, name, args):
        if self.active and name == "ctypes.dlopen":
            row = {"index": len(self.rows), "event": name, "path": args[0]}
            event(self.stream, row); self.rows.append(row)
    def __exit__(self, kind, value, tb):
        self.active = False; self.completed = kind is None; self.stream.close()
    def receipt(self):
        return {"attempts": len(self.rows), "scope_completed": self.completed,
                "active": self.active, "journal": identity(self.path)}

def invoke(index, library, buffers, stream, counts):
    audit.deny_subject_execution("poll-zero-real-dispatcher-entry")
    argv, before, binding = buffers.arguments(), buffers.memory(), library.check()
    function = library.functions[ENTRY]; adapter.verify_function(function)
    event(stream, {"index": index, "event": "attempt", "entry": ENTRY, "side": "hia",
                   "signature": adapter.signature(), "argv": argv})
    counts["hia_attempts"] += 1
    value = function(*argv); counts["hia_returns"] += 1
    event(stream, {"index": index, "event": "return", "entry": ENTRY, "side": "hia",
                   "signature": adapter.signature(), "value": value})
    adapter.typed_return(value)
    return {"called": True, "entry": ENTRY, "signature": adapter.signature(), "argv": argv,
            "before": before, "after": buffers.memory(), "value": value,
            "library_before": binding, "library_after": library.check()}

def expected_events(row):
    observation = row["hia"]
    common = {"index": row["index"], "entry": ENTRY, "side": "hia", "signature": adapter.signature()}
    return [dict(common, event="attempt", argv=observation["argv"]),
            dict(common, event="return", value=observation["value"])]

def verify_events(stream, row):
    for expected in expected_events(row):
        try: actual = strict(next(stream))
        except StopIteration as error: raise ValueError("Missing dispatcher FFI event") from error
        require(exact(actual, expected), "Actual typed dispatcher FFI event differs")

def verify_library_receipt(receipt, metadata):
    transport.check_identity(metadata["file"]); raw = Path(metadata["file"]["path"]).read_bytes()
    parsed = elf(raw); text = parsed["sections"][".text"]["data"]
    binding = {"file_bytes": len(raw), "file_sha256": sha(raw),
               "text_bytes": len(text), "text_sha256": sha(text), "seals": ALL_SEALS,
               "exports": metadata["exports"],
               "admitted_object_sha256": [sha(Path(p).read_bytes()) for p in metadata["object_paths"]],
               "profile": "original-vfs-sealed-multi-object-link"}
    require(exact(receipt["file"], metadata["file"]) and exact(receipt["binding"], binding) and
            receipt["called_exports"] == [ENTRY] and receipt["bound_exports"] == metadata["exports"],
            "Saved sealed multi-object receipt differs")
    require(type(receipt["text_base"]) is int and 0 < receipt["text_base"] <
            receipt["text_base"] + len(text) < 1 << 64, "Saved mapped text span differs")
    name = receipt["sealed_path"]
    require(type(name) is str and name.startswith("/proc/self/fd/") and
            name.rsplit("/", 1)[1].isdecimal(), "Saved library was not an immutable memfd")
    return binding

COUNT_KEYS = ("hia_calls", "original_c_calls", "candidate_calls", "nonpoll_calls",
              "poll_calls", "original_router_control_calls", "complete_owners_observed")

def increment_counts(counts, checked):
    counts["hia_calls"] += 1
    counts["candidate_calls"] += int(checked["variant"] == "candidate")
    counts["nonpoll_calls"] += int(checked["variant"] == "candidate" and checked["category"] != "poll")
    counts["poll_calls"] += int(checked["variant"] == "candidate" and checked["category"] == "poll")
    counts["original_router_control_calls"] += int(checked["variant"] == "original")
    counts["complete_owners_observed"] += 3

def acquire(output, build_path):
    audit.deny_subject_execution("poll-zero-dispatcher-acquisition")
    built = verify_build(build_path)
    output = Path(output).resolve(); output.mkdir(parents=True, exist_ok=False)
    frozen = inputs(); snapshot(output, frozen)
    report = {"schema": SCHEMA + ".acquisition", "status": "RUNNING", "output": str(output),
              "source_inputs": frozen, "build_report": identity(build_path), "runtime": runtime_identity(),
              "libraries": {}, "hia_attempts": 0, "hia_returns": 0, "library_loads": 0,
              "new_compilers": 0, "new_prelink_calls": 0, "guest_executions": 0,
              "default_runtime_adopted": False, "comparison": "independent-literal-dispatcher-fixtures",
              "original_C_oracle_claimed": False, "full_linux_acceptance": "HOLD"}
    report.update({key: 0 for key in COUNT_KEYS}); save(output / "report.json", report)
    loaded = {}; failure = None; observer = LoadAttempts(output / "load-attempts.jsonl")
    try:
        with observer:
            for name in ("candidate", "original"):
                loaded[name] = LinkedLibrary(built["libraries"][name])
                report["libraries"][name] = loaded[name].receipt(); report["library_loads"] += 1
                save(output / "report.json", report)
        report["load_attempts"] = observer.receipt()
        with gzip.open(output / "observations.jsonl.gz", "xt") as records, (output / "events.jsonl").open("x") as events:
            for index, spec in enumerate(adapter.plan(original_control=True)):
                owner = None; row_error = None
                try:
                    owner = adapter.Buffers(spec, index); library = loaded[spec["variant"]]
                    observation = invoke(index, library, owner, events, report)
                    row = {"index": index, "spec": spec, "hia": observation,
                           "comparison": "independent-literal-dispatcher-fixtures", "original_c": None}
                    event(records, row)
                    checked = adapter.verify_row(row, spec, index, library.check())
                    increment_counts(report, checked); save(output / "report.json", report)
                except BaseException as error:
                    row_error = error; raise
                finally:
                    if owner is not None:
                        try: owner.close()
                        except BaseException as error:
                            if row_error is None: raise
                            row_error.add_note("complete-owner cleanup: " + repr(error))
        verify_sources(output, frozen)
        report.update(status="PASS", observations=identity(output / "observations.jsonl.gz"),
                      events=identity(output / "events.jsonl"),
                      complete_owner_and_loaded_text_each_call=True,
                      native_access_order_equivalence_claimed=False)
    except BaseException as error:
        failure = error; report.update(status="FAIL", error=repr(error), traceback=traceback.format_exc())
    finally:
        errors = []
        for library in loaded.values():
            try: library.close()
            except BaseException as error: errors.append(repr(error))
        if errors:
            report.update(status="FAIL", cleanup_errors=errors)
            if failure is None: failure = ValueError("Library cleanup failed: " + repr(errors))
        report["load_attempts"] = observer.receipt()
        report["output_files"] = artifacts(output); save(output / "report.json", report)
    if failure is not None: raise failure
    try: verify_acquisition(output / "report.json")
    except BaseException as error:
        report.update(status="FAIL", failure_stage="final-saved-acquisition-verification",
                      error=repr(error), traceback=traceback.format_exc(), output_files=artifacts(output))
        save(output / "report.json", report); raise
    return report

def verify_acquisition(path):
    path = Path(path).resolve(); report = strict(path.read_bytes()); output = Path(report["output"])
    require(path == output / "report.json" and report["schema"] == SCHEMA + ".acquisition" and
            report["status"] == "PASS", "Incomplete real dispatcher acquisition")
    verify_sources(output, report["source_inputs"]); transport.check_identity(report["build_report"])
    built = verify_build(report["build_report"]["path"])
    require(exact(report["runtime"], runtime_identity()) and
            set(report["libraries"]) == {"candidate", "original"}, "Acquisition runtime/library inventory changed")
    bindings = {name: verify_library_receipt(report["libraries"][name], metadata)
                for name, metadata in built["libraries"].items()}
    require(report["libraries"]["candidate"]["sealed_path"] != report["libraries"]["original"]["sealed_path"],
            "Independent linked libraries share one descriptor")
    spans = [(row["text_base"], row["text_base"] + row["binding"]["text_bytes"])
             for row in report["libraries"].values()]
    require(spans[0][1] <= spans[1][0] or spans[1][1] <= spans[0][0], "Loaded library text overlaps")
    loads = report["load_attempts"]; transport.check_identity(loads["journal"])
    expected_loads = [{"index": i, "event": "ctypes.dlopen", "path": report["libraries"][name]["sealed_path"]}
                      for i, name in enumerate(("candidate", "original"))]
    require(exact([strict(line) for line in Path(loads["journal"]["path"]).read_bytes().splitlines()],
                  expected_loads) and exact(loads, {"attempts":2, "scope_completed":True,
                  "active":False, "journal":loads["journal"]}), "Actual acquisition loads differ")
    for key in ("observations", "events"): transport.check_identity(report[key])
    counts = {key: 0 for key in COUNT_KEYS}; rows = []
    with gzip.open(report["observations"]["path"], "rt") as records, Path(report["events"]["path"]).open() as stream:
        events = iter(stream)
        for index, spec in enumerate(adapter.plan(original_control=True)):
            try: row = strict(next(records))
            except StopIteration as error: raise ValueError("Missing real dispatcher record") from error
            checked = adapter.verify_row(row, spec, index, bindings[spec["variant"]])
            verify_events(events, row); increment_counts(counts, checked); rows.append(row)
        require(next(records, None) is None and next(events, None) is None, "Unexpected extra record/event")
    expected = {"hia_calls":86, "original_c_calls":0, "candidate_calls":85, "nonpoll_calls":57,
                "poll_calls":28, "original_router_control_calls":1, "complete_owners_observed":258}
    require(exact(counts, expected) and exact({key:report[key] for key in COUNT_KEYS}, expected),
            "Actual complete fixture counts differ")
    require(exact({key:report[key] for key in ("hia_attempts","hia_returns","library_loads","new_compilers",
                "new_prelink_calls","guest_executions","default_runtime_adopted")},
            {"hia_attempts":86,"hia_returns":86,"library_loads":2,"new_compilers":0,
             "new_prelink_calls":0,"guest_executions":0,"default_runtime_adopted":False}),
            "Acquisition execution scope differs")
    require(report["comparison"] == "independent-literal-dispatcher-fixtures" and
            report["original_C_oracle_claimed"] is False and report["full_linux_acceptance"] == "HOLD" and
            report["complete_owner_and_loaded_text_each_call"] is True and
            report["native_access_order_equivalence_claimed"] is False, "Acquisition claim changed")
    require(exact(report["output_files"], artifacts(output)), "Acquisition evidence inventory changed")
    return report, built, rows, bindings

def changed_byte(row, phase, role, position):
    memory = row["hia"][phase]; data = bytearray.fromhex(memory["roots"][role]["complete_hex"])
    data[position] ^= 1; memory["roots"][role]["complete_hex"] = data.hex()

def negative_records(rows):
    base = next(row for row in rows if row["spec"]["case"]["label"] == "poll-single-last-record-arena-4192")
    original = rows[-1]; output = []
    def add(name, mutate, source=base):
        damaged = copy.deepcopy(source); mutate(damaged)
        require(not exact(damaged, source), "Saved corruption did not change a record")
        output.append((name, source, damaged))
    add("return-high32", lambda r: r["hia"].update(value=r["hia"]["value"] + (1 << 32)))
    add("return-float", lambda r: r["hia"].update(value=float(r["hia"]["value"])))
    add("return-bool", lambda r: r["hia"].update(value=True))
    add("called-integer", lambda r: r["hia"].update(called=1))
    add("readonly-public-parameter", lambda r: r["hia"]["signature"]["parameters"].__setitem__(0, "readonly-void-pointer"))
    add("loaded-binding", lambda r: r["hia"]["library_after"].update(seals=0))
    add("fabricated-original-C", lambda r: r.update(original_c={"called":True,"value":1}))
    add("index-float", lambda r: r.update(index=float(r["index"])))
    add("changed-trusted-spec", lambda r: r["spec"]["case"].update(expected_return_u64=0))
    add("old-router-claimed-success", lambda r: r["hia"].update(value=1), original)
    for word in range(6):
        add("argv-word-" + str(word), lambda r, word=word:
            r["hia"]["argv"].__setitem__(word, r["hia"]["argv"][word] + 1))
    for phase in ("before", "after"):
        for role in range(3):
            add("owner-body-" + phase + "-" + str(role), lambda r, phase=phase, role=role:
                changed_byte(r, phase, role, r["hia"][phase]["roots"][role]["description"]["offset"]))
    for role in range(3):
        add("whole-prefix-" + str(role), lambda r, role=role: changed_byte(r, "after", role, 0))
        add("whole-suffix-" + str(role), lambda r, role=role: changed_byte(r, "after", role, -1))
    def ignored_normalization(row):
        before, after = row["hia"]["before"], row["hia"]["after"]
        offset = after["roots"][0]["description"]["offset"]
        old = bytes.fromhex(before["roots"][0]["complete_hex"])
        raw = bytearray.fromhex(after["roots"][0]["complete_hex"])
        raw[offset + 4:offset + 8] = old[offset + 4:offset + 8]
        after["roots"][0]["complete_hex"] = raw.hex()
    add("ignored-request-normalization", ignored_normalization)
    def move_after(row):
        memory = row["hia"]["after"]; description = memory["roots"][0]["description"]
        description["base"] += 0x100000; description["body_address"] += 0x100000
        memory["views"][0]["address"] += 0x100000
    add("owner-relocation", move_after)
    def overlap(row):
        memory = row["hia"]["after"]; first = memory["roots"][0]["description"]
        second = memory["roots"][1]["description"]
        second["base"] = first["base"] + first["bytes"] - 1
        second["body_address"] = second["base"] + second["offset"]
        memory["views"][1]["address"] = second["body_address"]
    add("canary-only-overlap", overlap)
    add("trimmed-complete-capture", lambda r: r["hia"]["after"]["roots"][2].update(
        complete_hex=r["hia"]["after"]["roots"][2]["complete_hex"][:-2]))
    require(len(output) == 32 and len({name for name, _, _ in output}) == 32, "Record control inventory changed")
    return output

def negative_events(rows):
    source = next(row for row in rows if row["spec"]["case"]["label"] == "poll-single-last-record-arena-4192")
    clean = expected_events(source); output = []
    def add(name, mutate):
        damaged = copy.deepcopy(clean); mutate(damaged)
        require(not exact(damaged, clean), "Event corruption did not change data")
        output.append((name, source, damaged))
    add("missing-attempt", lambda r: r.pop(0))
    add("missing-return", lambda r: r.pop())
    add("event-index-float", lambda r: r[0].update(index=float(r[0]["index"])))
    add("wrong-public-entry", lambda r: r[0].update(entry="native_vfs_poll_zero_v1"))
    add("event-return-float", lambda r: r[1].update(value=float(r[1]["value"])))
    add("event-original-C-side", lambda r: r[0].update(side="original_c"))
    add("event-swapped-owner", lambda r: r[0]["argv"].__setitem__(0, r[0]["argv"][2]))
    add("event-high-return", lambda r: r[1].update(value=r[1]["value"] + (1 << 32)))
    require(len(output) == 8, "Event control inventory changed")
    return output

def damaged_checks(rows, bindings):
    result = []
    for name, source, damaged in negative_records(rows):
        caught = None
        try:
            adapter.verify_row(damaged, source["spec"], source["index"], bindings[source["spec"]["variant"]])
        except (ValueError, TypeError, KeyError, IndexError) as error:
            caught = {"type":type(error).__name__, "message":str(error)}
        require(caught is not None, "Corrupted actual record was accepted: " + name)
        result.append({"kind":"saved-record", "name":name, "source_index":source["index"],
                       "damaged":damaged, "rejection":caught, "new_targets":0})
    for name, source, damaged in negative_events(rows):
        caught = None
        try:
            lines = iter(json.dumps(row, sort_keys=True, allow_nan=False) + "\n" for row in damaged)
            verify_events(lines, source)
            require(next(lines, None) is None, "Extra corrupted event")
        except (ValueError, TypeError, KeyError, IndexError) as error:
            caught = {"type":type(error).__name__, "message":str(error)}
        require(caught is not None, "Corrupted actual FFI event accepted: " + name)
        result.append({"kind":"ffi-event", "name":name, "source_index":source["index"],
                       "damaged":damaged, "rejection":caught, "new_targets":0})
    require(len(result) == 40, "Complete saved control inventory changed")
    return result

def worker_argv(output, build_path):
    return [str(Path(sys.executable).resolve()), "-I", "-S", "-B", str(Path(__file__).resolve()),
            "--acquire", str(Path(build_path).resolve()), "--output", str(output / "observed")]

def worker_process(output, build_path):
    audit.deny_subject_execution("poll-zero-dispatcher-worker")
    output = Path(output).resolve(); output.mkdir(parents=True, exist_ok=False)
    argv = worker_argv(output, build_path)
    environment = {"PATH":"/usr/bin:/bin", "LANG":"C", "LC_ALL":"C", "TMPDIR":str(output)}
    result = {"argv":argv,"cwd":str(ROOT),"environment":environment,"timeout_seconds":900,
        "start_new_session":True,"stdin":"DEVNULL","started":False,"popen_attempted":False,"pid":None,
        "exit":None,"terminal_observed":False,"process_group_stopped":False,"error":None,
        "cleanup_events":[],"signal_events":[],"pending_signals_at_cutoff":[],
        "stdout":None,"stderr":None,"capture_errors":[],"status":"PREPARING",
        "report_path":str(output / "observed/report.json")}
    receipt = output / "process.json"; save(receipt, result)
    process = None; failure = None; installed = {}; phase = "preparation"; began = time.monotonic_ns()
    def interrupted(number, frame):
        result["signal_events"].append({"signal":number,"phase":phase,"monotonic_ns":time.monotonic_ns()})
    try:
        for number in SIGNALS:
            installed[number] = signal.getsignal(number); signal.signal(number, interrupted)
        with (output / "stdout").open("xb") as stdout, (output / "stderr").open("xb") as stderr:
            if result["signal_events"]: raise InterruptedError("Cancelled before worker launch")
            result["popen_attempted"] = True
            process = subprocess.Popen(argv,cwd=ROOT,env=environment,stdin=subprocess.DEVNULL,
                stdout=stdout,stderr=stderr,start_new_session=True)
            result.update(started=True,pid=process.pid,status="RUNNING"); save(receipt,result); phase="wait"
            deadline=time.monotonic()+900
            while True:
                if result["signal_events"]: raise InterruptedError("Worker cancellation requested")
                if os.waitid(os.P_PID,process.pid,os.WEXITED|os.WNOHANG|os.WNOWAIT) is not None: break
                if time.monotonic() >= deadline: raise subprocess.TimeoutExpired(argv,900)
                time.sleep(0.02)
    except BaseException as error:
        failure=error
    finally:
        phase="cleanup"
        for attempt in (1,2):
            try:
                stopped=processes.stop_process_group(process)
                result["cleanup_events"].append({"attempt":attempt,"stopped":stopped,"error":None})
                result["process_group_stopped"]=stopped; break
            except BaseException as error:
                result["cleanup_events"].append({"attempt":attempt,"stopped":False,"error":repr(error)})
                if failure is None: failure=error
                if process is None or process.returncode is not None: break
        for channel in ("stdout","stderr"):
            try:
                result[channel]=identity(output/channel) if (output/channel).is_file() else None
                require(result[channel] is not None,"Missing worker stream: "+channel)
            except BaseException as error:
                result["capture_errors"].append({"channel":channel,"error":repr(error)})
                if failure is None: failure=error
        signal.pthread_sigmask(signal.SIG_BLOCK,SIGNALS)
        result["pending_signals_at_cutoff"]=sorted(set(signal.sigpending())&set(SIGNALS))
        if (result["signal_events"] or result["pending_signals_at_cutoff"]) and failure is None:
            failure=InterruptedError("Cancelled before worker terminal cutoff")
        result.update(exit=None if process is None else process.returncode,
            terminal_observed=process is not None and type(process.returncode) is int,
            error=None if failure is None else repr(failure),elapsed_ns=time.monotonic_ns()-began)
        result["status"]="PASS" if failure is None and result["exit"]==0 and result["terminal_observed"] and result["process_group_stopped"] else "FAIL"
        save(receipt,result)
        for number,handler in installed.items(): signal.signal(number,handler)
        # This is a standalone CLI; keep INT/TERM blocked after terminal cutoff.
    if failure is not None: raise failure
    verify_worker(result,output,build_path)
    return result

def verify_worker(row, output, build_path):
    expected = {"argv":worker_argv(output,build_path),"cwd":str(ROOT),
        "environment":{"PATH":"/usr/bin:/bin","LANG":"C","LC_ALL":"C","TMPDIR":str(output)},
        "timeout_seconds":900,"start_new_session":True,"stdin":"DEVNULL",
        "started":True,"popen_attempted":True,"exit":0,"terminal_observed":True,
        "process_group_stopped":True,"error":None,
        "cleanup_events":[{"attempt":1,"stopped":True,"error":None}],
        "signal_events":[],"pending_signals_at_cutoff":[],"capture_errors":[],
        "status":"PASS","report_path":str(output/"observed/report.json")}
    require(exact({key:row[key] for key in expected},expected) and
            type(row["pid"]) is int and row["pid"] > 0 and
            type(row["elapsed_ns"]) is int and row["elapsed_ns"] >= 0,
            "Actual bounded dispatcher worker receipt differs")
    for key in ("stdout","stderr"):
        transport.check_identity(row[key])
        require(Path(row[key]["path"]) == output/key, "Worker capture path differs")
    require(Path(row["stderr"]["path"]).read_bytes() == b"", "Worker stderr not empty")
    result = strict(Path(row["stdout"]["path"]).read_bytes())
    expected_result={"schema":SCHEMA+".acquisition","status":"PASS","hia_calls":86,"original_c_calls":0}
    require(exact(result,expected_result),"Actual worker stdout summary differs")
    require(exact(strict((output/"process.json").read_bytes()),row),"Worker process receipt changed")

def _verify_campaign_contents(output, report, acquired):
    observed, built, rows, bindings = acquired
    require(report["schema"] == SCHEMA + ".campaign" and report["status"] == "PASS",
            "Incomplete dispatcher campaign")
    verify_sources(output,report["source_inputs"])
    for key in ("build_report","acquisition_report","worker_process","saved_controls"):
        transport.check_identity(report[key])
    require(exact(report["build_report"],observed["build_report"]) and
            Path(report["acquisition_report"]["path"]) == output/"worker/observed/report.json" and
            Path(report["worker_process"]["path"]) == output/"worker/process.json",
            "Campaign phase path binding differs")
    process = strict(Path(report["worker_process"]["path"]).read_bytes())
    verify_worker(process,output/"worker",report["build_report"]["path"])
    damaged = damaged_checks(rows,bindings)
    with gzip.open(report["saved_controls"]["path"],"rt") as stream:
        actual = [strict(line) for line in stream]
    require(exact(actual,damaged),"Saved actual corruption controls differ")
    expected={"hia_calls":86,"original_c_calls":0,"candidate_calls":85,"nonpoll_calls":57,
              "poll_calls":28,"original_router_control_calls":1,"ffi_events":172,
              "saved_record_controls":32,"saved_event_controls":8,"saved_controls_count":40,
              "new_compilers":0,"new_prelink_calls":0,"subject_library_loads":2,
              "guest_executions":0,"default_runtime_adopted":False,"added_default_objects":0}
    require(exact({key:report[key] for key in expected},expected) and
            report["full_linux_acceptance"]=="HOLD" and report["original_C_oracle_claimed"] is False,
            "Campaign actual scope/counts differ")
    require(exact(report["runtime"],observed["runtime"]) and
            exact(report["source_inputs"],observed["source_inputs"]),"Campaign/worker provenance differs")
    require(exact(report["output_files"],artifacts(output)),"Complete campaign inventory changed")
    return report

def campaign(output, build_path):
    audit.deny_subject_execution("poll-zero-dispatcher-campaign")
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    frozen=inputs();snapshot(output,frozen)
    report={"schema":SCHEMA+".campaign","status":"RUNNING","output":str(output),
            "source_inputs":frozen,"build_report":identity(build_path),
            "runtime":runtime_identity(),"hia_calls":0,"original_c_calls":0,
            "new_compilers":0,"new_prelink_calls":0,"subject_library_loads":0,
            "guest_executions":0,"default_runtime_adopted":False,"added_default_objects":0,
            "original_C_oracle_claimed":False,"full_linux_acceptance":"HOLD"}
    save(output/"report.json",report)
    try:
        worker_process(output/"worker",build_path)
        report["worker_process"]=identity(output/"worker/process.json")
        report["acquisition_report"]=identity(output/"worker/observed/report.json")
        acquired=verify_acquisition(report["acquisition_report"]["path"])
        observed,built,rows,bindings=acquired
        controls=damaged_checks(rows,bindings)
        with gzip.open(output/"saved-controls.jsonl.gz","xt") as stream:
            for row in controls:event(stream,row)
        report["saved_controls"]=identity(output/"saved-controls.jsonl.gz")
        for key in COUNT_KEYS:report[key]=observed[key]
        report.update(ffi_events=172,saved_record_controls=32,saved_event_controls=8,
            saved_controls_count=40,subject_library_loads=2,status="PASS")
        verify_sources(output,frozen)
        report["output_files"]=artifacts(output);save(output/"report.json",report)
        _verify_campaign_contents(output,report,acquired)
    except BaseException as error:
        report.update(status="FAIL",error=repr(error),traceback=traceback.format_exc())
        raise
    finally:
        report["output_files"]=artifacts(output);save(output/"report.json",report)
    return report

def verify_report(path):
    path=Path(path).resolve();report=strict(path.read_bytes());output=Path(report["output"])
    require(path==output/"report.json","Campaign report path differs")
    transport.check_identity(report["acquisition_report"])
    acquired=verify_acquisition(report["acquisition_report"]["path"])
    return _verify_campaign_contents(output,report,acquired)

def saved_replay(output,path):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    result={"schema":SCHEMA+".saved-replay","status":"RUNNING",
            "campaign_report":identity(path),"new_targets":0,"new_compilers":0,
            "new_library_loads":0,"new_prelink_calls":0,"guest_executions":0,
            "default_runtime_adopted":False}
    guard=None;save(output/"report.json",result)
    try:
        report=strict(Path(path).read_bytes());transport.check_identity(report["build_report"])
        built=strict(Path(report["build_report"]["path"]).read_bytes())
        libraries={name:row["file"]["path"] for name,row in built["libraries"].items()}
        require(set(libraries)=={"candidate","original"},"Exact two bound linked ELF inputs required")
        guard=audit.ReplayAudit(libraries,native.trusted_decoder(),native.stack.decode,
                               event_path=output/"execution-audit.jsonl")
        with guard: verified=verify_report(path)
        receipt=guard.receipt()
        require(receipt["scope_completed"] is True and receipt["active"] is False and
                type(receipt["static_decoder_subprocess_attempts"]) is int and
                receipt["static_decoder_subprocess_attempts"]==2 and
                type(receipt["rejected_attempts"]) is int and receipt["rejected_attempts"]==0,
                "Saved replay attempted an operation beyond two original complete-text decoders")
        result.update(status="PASS",replayed_hia_calls=verified["hia_calls"],
            replayed_original_c_calls=0,saved_record_controls=32,saved_event_controls=8,
            execution_audit=receipt,execution_audit_journal=identity(output/"execution-audit.jsonl"))
        save(output/"report.json",result);return result
    except BaseException as error:
        result.update(status="FAIL",error=repr(error),traceback=traceback.format_exc())
        if guard is not None:result["execution_audit"]=guard.receipt()
        save(output/"report.json",result);raise

def planned():
    rows=list(adapter.plan(original_control=True))
    require(len(rows)==86 and sum(row["case"]["category"]=="poll" for row in rows)==28,
            "Literal dispatcher fixture inventory changed")
    return {"schema":SCHEMA+".plan","status":"PLAN_ONLY","candidate_calls":85,
        "nonpoll_calls":57,"poll_calls":28,"original_router_control_calls":1,
        "hia_calls":86,"original_c_calls":0,"ffi_events":172,
        "independently_compiled_sources":28,"subject_compiler_processes":56,
        "gate_compiler_processes":3,"compiler_attempts":59,"prelink_calls":3,
        "object_bundles":[[3,5,2],[23,53,36],[23,53,36]],
        "build_library_loads":6,"build_system_handle_loads":3,"build_dlopen_attempts":9,
        "acquisition_library_loads":2,"saved_record_controls":32,"saved_event_controls":8,
        "saved_decoder_processes":2,"default_runtime_adopted":False,"guest_executions":0,
        "new_targets":0,"new_compilers":0,"scope":"original VFS builder + literal dispatcher observations"}

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    mode=parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--plan",action="store_true")
    mode.add_argument("--build",action="store_true")
    mode.add_argument("--run",type=Path)
    mode.add_argument("--replay",type=Path)
    mode.add_argument("--acquire",type=Path)
    parser.add_argument("--output",type=Path)
    parser.add_argument("--core-compiler",type=Path)
    parser.add_argument("--views-compiler-dir",type=Path)
    parser.add_argument("--subviews-compiler-dir",type=Path)
    parser.add_argument("--disjoint-compiler-dir",type=Path)
    args=parser.parse_args()
    require(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode,"Use -I -S -B Python")
    installed={}
    def interrupted(number,frame):
        raise InterruptedError("Dispatcher qualification interrupted by signal "+str(number))
    try:
        for number in SIGNALS:
            installed[number]=signal.getsignal(number);signal.signal(number,interrupted)
        if args.plan:result=planned()
        else:
            require(args.output is not None,"Fresh explicit output directory required")
            if args.build:
                require(all((args.core_compiler,args.views_compiler_dir,args.subviews_compiler_dir,
                             args.disjoint_compiler_dir)),"All four existing qualified profiles required")
                result=build(args.output,args.core_compiler,args.views_compiler_dir,
                             args.subviews_compiler_dir,args.disjoint_compiler_dir)
            elif args.run:result=campaign(args.output,args.run)
            elif args.acquire:result=acquire(args.output,args.acquire)
            else:result=saved_replay(args.output,args.replay)
        print(json.dumps(result if args.plan else {key:result[key] for key in
            ("schema","status","hia_calls","original_c_calls","replayed_hia_calls",
             "replayed_original_c_calls") if key in result},sort_keys=True))
    finally:
        for number,handler in installed.items():signal.signal(number,handler)

if __name__=="__main__":
    main()
