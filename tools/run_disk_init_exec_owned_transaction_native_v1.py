#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify the actual ordinary owned-prepare/joint/terminal-table native graph.

The primary 22-object graph starts with caller-owned capture/input bytes.
Every later status, lease, packet, binding, pending state and table is produced
by the real linked HIA callees. Two separately compiled source-fault graphs
exercise the original binder refusal and original successful/refused rollback.
"""
from __future__ import annotations
import argparse
import ast
from collections import Counter
import ctypes as C
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import struct
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit("Owned exec native evidence requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import author_disk_init_exec_owned_transaction_v1 as author
import author_disk_init_exec_joint_frames_const_compact_v1 as compact_owner
import disk_init_exec_owned_transaction_reference_v1 as reference
import disk_init_exec_commit_prepare_compact_v1_build_support as prepare
import disk_init_pmm_build_support as pmm
import run_disk_init_exec_joint_frames_native_v1 as owner_native
import check_saved_disk_init_exec_joint_frames_native_v1 as retained_reader
import restore_hia_production_runtime_toolchains_v1 as restored
import hia_link_views_support as views

SCHEMA = "heptakernel.disk-init-exec-owned-transaction-native.v1"
ROLES = ("owned", "prepare", "joint", "image", "fd_plan", "fd_close", "metadata",
         "layout", "pages", "fill", "vectors", "nonblock", "return_frame",
         "owner", "pmm", "shadow", "bind", "live", "bound", "mm_owner", "pending", "tables")
FIELDS = ("name","kind","parameters","result","effects","register_words","calls","contract")
# Complete source identities; all are ordinary and no static builder is invoked.
EXTRA = {
    "owner":("src/disk_init_exec_joint_frames_const_compact_v1.hepta","disjoint",
        "ed31d0d1cd06c24c1d6453eb4fa08dc9869bd7e23be730ad52c68b40f16b98c8"),
    "shadow":("src/disk_init_exec_shadow_tables_v1.hepta","disjoint",
        "42d61be842b00af33fb213cb59cfde2962cd11d7609db81461be8b888c28606f"),
    "bind":("src/disk_init_exec_joint_bind_v1.hepta","disjoint",
        "0f233f8b68a8e42a28dcc41f351833f969b3c26a89da753c213f7fe3d692709f"),
    "live":("src/disk_init_exec_joint_live_context_v1.hepta","disjoint",
        "ad93914245121df68d2846adb1c70eb520a5706d8b8014ba898ed40302571aa3"),
    "bound":("src/disk_init_exec_joint_bound_context_v1.hepta","disjoint",
        "a67225b467593b0d04cc7521a5b6d34172944e7a47b22cf1334ec0f730fb3e1f"),
    "mm_owner":("src/disk_init_current_mm_ownership_v1.hepta","views",
        "04cd3191ffa2ac8c6e9bbe85c392faf7736ebef4d32df45ed87d5efd85c1e0fb"),
    "pending":("src/disk_init_current_mm_pending_v1.hepta","disjoint",
        "1b1e933a824b1f802a97793682517c37f6c574467d697df230544254cc04f935"),
    "tables":("src/disk_init_exec_terminal_tables_v1.hepta","disjoint",
        "a1b1dc085e4bf6a89f6cb5ca12cecef3afd32998e9542cabee8074b2aa611df2"),
}
NEW_FILES = (
    "tools/author_disk_init_exec_owned_transaction_v1.py",
    "src/disk_init_exec_owned_transaction_v1.hepta",
    "compatibility/disk-init-exec-owned-transaction-v1-abi.json",
    "tests/disk_init_exec_owned_transaction_reference_v1.py",
    "tools/run_disk_init_exec_owned_transaction_native_v1.py",
    "tools/check_saved_disk_init_exec_owned_transaction_native_v1.py",
    "tests/test_disk_init_exec_owned_transaction_reference_v1.py",
    "tools/author_disk_init_exec_joint_frames_const_compact_v1.py",
    "src/disk_init_exec_joint_frames_const_compact_v1.hepta",
    "compatibility/disk-init-exec-joint-frames-const-compact-v1-abi.json",
    "tests/test_disk_init_exec_joint_frames_const_compact_v1.py",
)
identity, write_json = owner_native.identity, owner_native.write_json


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def normalized(value):
    """JSON round-trip shape with no bool/int equivalence or key collisions."""
    if value is None or type(value) in (str,int,bool):
        return value
    if isinstance(value,(list,tuple)):
        return [normalized(item) for item in value]
    if isinstance(value,dict):
        out = {}
        for key,item in value.items():
            require(type(key) in (str,int), "JSON object key type")
            key = str(key)
            require(key not in out, "JSON object key collision")
            out[key] = normalized(item)
        return out
    raise AssertionError(("non-JSON value",type(value).__name__))


def same_json(a,b,label):
    require(json.dumps(normalized(a),sort_keys=True,separators=(",",":"),allow_nan=False) ==
            json.dumps(normalized(b),sort_keys=True,separators=(",",":"),allow_nan=False),label)


def source_rows(fault=None):
    require(fault is None or fault in author.FAULTS, "explicit source control")
    raw = author.source()
    require(author.SOURCE.read_bytes() == raw, "authored owned caller")
    require(json.loads(author.ABI.read_bytes()) == author.contract(raw), "owned caller complete contract")
    prepare.source_binding()
    providers = prepare.prior.image.provider_sources()
    entries = {}
    def add(role,profile,raw,origin):
        require(role not in entries and type(raw) is bytes, "unique complete source")
        prefix = {"disjoint":b"hepta.hia.program.disjoint.v1",
                  "views":b"hepta.hia.program.link-views.v1"}[profile]
        require(raw.startswith(b"hia-asm.v1 "+prefix+b" selfhost_elf\n"), ("ordinary profile",role))
        require(all(token not in raw for token in
                    (b"privilege",b"x86.",b"mmio.",b"atomic.",b"buffer.address",b"borrow.address")),
                ("ordinary-only graph",role))
        entries[role] = dict(role=role,profile=profile,source=raw,origin=origin,
                             source_sha256=sha(raw),source_bytes=len(raw))
    add("owned","disjoint",author.source(fault),author.SOURCE.relative_to(ROOT).as_posix())
    for role,path in (("prepare",prepare.SOURCE),("joint",prepare.prior.SOURCE),
                      ("image",prepare.prior.image.SOURCE),("vectors",prepare.prior.vectors.SOURCE),
                      ("nonblock",prepare.NONBLOCK),("return_frame",prepare.FRAME)):
        add(role,"disjoint",path.read_bytes(),path.relative_to(ROOT).as_posix())
    for role,raw in providers.items():
        profile = "views" if role in ("metadata","layout","fill") else "disjoint"
        add(role,profile,raw,prepare.prior.image.SOURCE_PATHS[role])
    import author_disk_init_exec_joint_frames_v1 as joint_author
    owner_binding, owner, pages = owner_native.source_binding(joint_author,pmm)
    require(sha(owner) == compact_owner.PARENT_SHA, "unchanged original joint owner")
    owner_compaction = compact_owner.source_binding()
    require((owner_compaction["source"],owner_compaction["sha256"]) ==
            (EXTRA["owner"][0],EXTRA["owner"][2]), "separately bound constant-only owner provider")
    same_json(source_abi(owner),source_abi(compact_owner.SOURCE.read_bytes()),
              "full original owner import/export signatures and call counts")
    add("pmm","views",pages,"src/pmm_multi_arena.hepta")
    for role,(path,profile,digest) in EXTRA.items():
        raw = (ROOT/path).read_bytes()
        require(sha(raw) == digest, ("pinned complete provider",role))
        add(role,profile,raw,path)
    require(set(entries) == set(ROLES) and len(entries) == 22, "complete 22-object source graph")
    rows = [entries[role] for role in ROLES]
    declarations = {row["role"]:source_abi(row["source"]) for row in rows}
    exports = [record for records in declarations.values() for record in records if record[1] == 2]
    imports = [record for records in declarations.values() for record in records if record[1] == 1]
    require(len(exports) == len({record[0] for record in exports}) == 30, "all 30 unique exports")
    public = {record[0]:record for record in exports}
    for record in imports:
        provider = public.get(record[0])
        require(provider is not None and record[2:6] == provider[2:6],
                ("complete ordinary import closure",record[0]))
    require(sum(map(len,declarations.values())) == 53 and sum(record[6] for record in imports) == 28,
            "53 ABI records and 28 actual rel32 call sites")
    require(Counter(row["profile"] for row in rows) == {"disjoint":17,"views":5},
            "qualified ordinary compiler selection")
    return rows


def source_abi(raw):
    types = {"u64":1,"u32":3,"readbuf":6,"mutbuf":7}
    effects = {"read":2,"write":4,"trap":8}
    functions = {}
    for match in re.finditer(rb"^fn (\w+)\(([^)]*)\) -> \((\w+)\) effects\(([^)]*)\)",raw,re.M):
        name,parameters,result,flags = [field.decode() for field in match.groups()]
        functions[name] = (parameters,result,flags)
    found = re.findall(rb"^exports\(([^)]*)\)",raw,re.M)
    require(len(found) == 1, "one public export declaration")
    records = []
    for name in found[0].decode().split(","):
        parameters,result,flags = functions[name]
        params = [types[item.split(":")[1]] for item in parameters.split(",") if item]
        records.append([name,2,params,types[result],sum(effects[item] for item in flags.split(",") if item),
                        sum(2 if p in (6,7) else 1 for p in params),0,1])
    for match in re.finditer(rb"^import (\w+)\(([^)]*)\) -> \((\w+)\) effects\(([^)]*)\)",raw,re.M):
        name,parameters,result,flags = [field.decode() for field in match.groups()]
        params = [types[item] for item in parameters.split(",") if item]
        calls = raw.count(('{"function":"'+name+'"}').encode())
        require(calls > 0, ("import actually called",name))
        records.append([name,1,params,types[result],sum(effects[item] for item in flags.split(",") if item),
                        sum(2 if p in (6,7) else 1 for p in params),calls,1])
    return records


def input_paths():
    """Deterministic repository closure, including dynamic source/author paths."""
    catalog,_ = restored.load_catalog()
    paths = set(prepare.source_paths()) | set(pmm.source_paths()) | set(prepare.unified.prelink_input_paths())
    paths.update(ROOT/name for name in NEW_FILES)
    paths.update(ROOT/name for name,_,_ in EXTRA.values())
    paths.update((ROOT/"tests/test_disk_init_current_mm_source_v1.py",restored.CATALOG,
                  compact_owner.PARENT,compact_owner.SOURCE,compact_owner.ABI))
    for name in catalog["validator_inputs"]:
        paths.add(ROOT/name)
    for capsule in catalog["capsules"].values():
        for field in ("archive","manifest"):
            paths.add(ROOT/capsule[field]["path"])
    paths.update({
        ROOT/"tools/author_disk_init_exec_joint_frames_v1.py",
        ROOT/"tools/author_disk_init_exec_joint_bind_v1.py",
        ROOT/"tools/author_disk_init_exec_joint_bound_context_v1.py",
        ROOT/"tools/author_disk_init_exec_joint_live_context_v1.py",
        ROOT/"tools/author_disk_init_current_mm_pending_v1.py",
        ROOT/"tools/author_disk_init_current_mm_ownership_v1.py",
        ROOT/"tools/author_disk_init_exec_terminal_tables_v1.py",
        ROOT/"compatibility/disk-init-exec-joint-bind-v1-abi.json",
        ROOT/"compatibility/disk-init-current-mm-pending-v1-abi.json",
        ROOT/"compatibility/disk-init-exec-terminal-tables-v1-abi.json",
    })
    pending = list(paths)
    seen = set()
    while pending:
        path = pending.pop().resolve()
        require(path.is_relative_to(ROOT) and path.is_file(), ("repository source closure",str(path)))
        if path in seen:
            continue
        seen.add(path)
        if path.suffix != ".py":
            continue
        tree = ast.parse(path.read_bytes())
        for node in ast.walk(tree):
            names = []
            if isinstance(node,ast.Import):
                names = [alias.name for alias in node.names]
            elif isinstance(node,ast.ImportFrom) and node.module:
                names = [node.module,*[node.module+"."+alias.name for alias in node.names]]
            for name in names:
                suffix = Path(*name.split(".")).with_suffix(".py")
                for candidate in (ROOT/suffix,ROOT/"tools"/suffix,ROOT/"tests"/suffix):
                    if candidate.is_file():
                        pending.append(candidate)
            if isinstance(node,ast.Constant) and isinstance(node.value,str):
                name = node.value
                if name.startswith(("src/","tools/","tests/","compatibility/","arch/","docs/")):
                    candidate = ROOT/name
                    if candidate.is_file():
                        pending.append(candidate)
    for module in tuple(sys.modules.values()):
        name = getattr(module,"__file__",None)
        if name:
            path = Path(name).resolve()
            if path.is_relative_to(ROOT) and path.is_file():
                require(path in seen, ("loaded module absent from deterministic closure",str(path)))
    return sorted(seen)


def manifest(paths):
    return {path.relative_to(ROOT).as_posix():
            {key:value for key,value in identity(path).items() if key != "path"} for path in paths}


def tool_identities():
    paths = {"python":Path(sys.executable).resolve()}
    for name in ("ld","nm","objdump"):
        selected = shutil.which(name)
        require(selected is not None, ("required original host tool",name))
        paths[name] = Path(selected).resolve()
    return {key:identity(path) for key,path in paths.items()}


def object_binding(row,spec):
    raw = Path(row["path"]).read_bytes()
    require(sha(raw) == row["object_sha256"] and row["source_sha256"] == spec["source_sha256"],
            ("compiled source/object identities",spec["role"]))
    parsed = retained_reader.elf(raw)
    require(struct.unpack_from("<HHI",raw,16) == (1,62,1), "original x86-64 relocatable")
    text = parsed["sections"][".text"]
    require((len(text["data"]),sha(text["data"])) == (row["text_bytes"],row["text_sha256"]),
            "complete compiled text")
    records = retained_reader.abi_records(parsed)
    same_json(records,row["abi"],"object ABI receipt")
    same_json([[record[key] for key in FIELDS] for record in records],
              source_abi(spec["source"]),"complete ABI agrees with complete source declarations")
    metadata = parsed["sections"][".hia.abi"]
    require((metadata["type"],metadata["flags"],metadata["alignment"],metadata["size"]) ==
            (1,0,8,32+320*len(records)), "complete ordinary metadata layout")
    public = {name:symbol for name,symbol in parsed["symbols"].items()
              if symbol["info"] == 18 and symbol["section"] == text["index"]}
    require(set(public) == {record["name"] for record in records if record["kind"] == 2},
            "complete native export set")
    require(all(0 <= symbol["value"] < symbol["value"]+symbol["size"] <= text["size"]
                for symbol in public.values()), "complete bounded exported functions")
    counts = {record["name"]:record["calls"] for record in records if record["kind"] == 1}
    seen = Counter()
    rela = parsed["sections"][".rela.text"]
    require(rela["size"] == 24*sum(counts.values()), "all declared call relocations")
    require(all(not value["size"] or name == ".rela.text"
                for name,value in parsed["sections"].items() if value["type"] in (4,9)),
            "no extra object relocation section")
    for at in range(0,rela["size"],24):
        offset,info,addend = struct.unpack_from("<QQq",rela["data"],at)
        require(info>>32 < len(parsed["records"]), "bounded relocation symbol")
        target = parsed["records"][info>>32]["name"]
        require(target in counts and info&0xffffffff == 4 and addend == -4,
                "only declared ordinary rel32 calls")
        require(1 <= offset and offset+4 <= text["size"] and
                text["data"][offset-1:offset+4] == b"\xe8"+bytes(4), "unchanged call relocation bytes")
        seen[target] += 1
    same_json(dict(seen),counts,"complete import call counts")
    return raw,parsed


def full_text(objects,specs,linked):
    parsed_rows = [object_binding(objects[spec["role"]],spec) for spec in specs]
    final = retained_reader.elf(Path(linked).read_bytes())
    bindings = retained_reader.bind_text(parsed_rows,final)
    metadata = bytearray()
    for raw,parsed in parsed_rows:
        section = parsed["sections"][".hia.abi"]
        metadata.extend(bytes((-len(metadata))%section["alignment"]))
        metadata.extend(section["data"])
    target = final["sections"][".hia.abi"]
    require((target["type"],target["flags"],target["alignment"]) == (1,0,8),
            "linked ordinary metadata attributes")
    require(target["data"] == metadata and len(metadata) == 17664,
            "all 53 records from all 22 complete original metadata sections")
    intervals = []
    for raw,parsed in parsed_rows:
        public = {name:sym for name,sym in parsed["symbols"].items()
                  if sym["info"] == 18 and sym["section"] == parsed["sections"][".text"]["index"]}
        bases = {final["symbols"][name]["value"]-sym["value"] for name,sym in public.items()}
        require(len(bases) == 1,"every export retains the same whole-object base")
        start = bases.pop()
        intervals.append((start,start+parsed["sections"][".text"]["size"]))
    intervals.sort()
    require(all(left[1] <= right[0] for left,right in zip(intervals,intervals[1:])),
            "all complete object texts are disjoint")
    return dict(bindings=bindings,metadata_bytes=len(metadata),metadata_sha256=sha(metadata),
                text_bytes=final["sections"][".text"]["size"],
                complete_text_sha256=sha(final["sections"][".text"]["data"]),
                all_original_sections_relocated=True,all_public_exports_bound=True,
                all_metadata_sections_bound=True,ordinary_objects=22,
                abi_records=53,external_rel32=28,public_exports=30)


def measure_stack(library):
    """Original strict native decoder/analyzer; no previous graph bound is reused."""
    path = Path(library).resolve()
    before = identity(path)
    parsed = prepare.elf(path.read_bytes())
    section = parsed["sections"][".text"]
    symbols = {name:row["value"] for name,row in parsed["symbols"].items()}
    decoder = Path(shutil.which("objdump") or "").resolve()
    decoder_id = identity(decoder)
    policy = prepare.stack.load_policy()
    require((policy["minimum_capacity_multiple"],policy["additional_reserve_bytes"]) == (3,4096),
            "unchanged strict capacity policy")
    instructions = prepare.stack.decode(section["data"],section["address"],decoder)
    measured = {}
    for name in (reference.OWNED,reference.ABORT,reference.TABLES,reference.HANDOFF):
        analyzer = prepare.stack.Analyzer(instructions,
            [(section["address"],section["address"]+section["size"])],symbols,-1,65536)
        bound = analyzer.function(symbols[name])
        require(bound["return_sites"] > 0 and not analyzer.handoff_sites,
                "complete ordinary return paths")
        complete = bound["bytes"]+8
        required = 3*complete+4096
        require(required <= 65536, ("complete composed standalone stack capacity",name,required))
        measured[name] = dict(export_stack_bytes=bound["bytes"],with_call_return_bytes=complete,
            required_stack_bytes=required,reachable_functions=len(analyzer.functions),
            critical_chain=bound["chain"])
    require(identity(path) == before and identity(decoder) == decoder_id,
            "decoder and complete library unchanged")
    return dict(library=before,checker=identity(Path(prepare.stack.__file__).resolve()),
                policy=identity(prepare.stack.POLICY.resolve()),decoder=decoder_id,exports=measured,
                required_stack_bytes=max(row["required_stack_bytes"] for row in measured.values()),
                fixed_stack_bytes=65536,minimum_capacity_multiple=3,additional_reserve_bytes=4096,
                complete_transitive_providers_analyzed=True,standalone_host_only=True,
                syscall_callback_and_guest_stack_qualified=False)


def execution_receipts():
    commands,loads = [],[]
    active = [True]
    def origin():
        frame = sys._getframe(2)
        while frame:
            path = Path(frame.f_code.co_filename)
            if path.is_absolute() and path.is_file() and path.resolve().is_relative_to(ROOT):
                path = path.resolve()
                return dict(source=identity(path),line=frame.f_lineno,function=frame.f_code.co_qualname)
            frame = frame.f_back
        raise AssertionError("Audited native operation has no repository call site")
    def audit(event,args):
        if not active[0]:
            return
        if event == "subprocess.Popen":
            executable,argv,cwd,env = args
            env = dict(os.environ if env is None else env)
            commands.append(dict(executable=os.fsdecode(executable),argv=[os.fsdecode(v) for v in argv],
                cwd=None if cwd is None else os.fsdecode(cwd),
                environment_sha256=sha(json.dumps(sorted(env.items()),separators=(",",":")).encode()),
                origin=origin()))
        elif event == "ctypes.dlopen":
            loads.append(dict(path=None if args[0] is None else os.fsdecode(args[0]),origin=origin()))
    sys.addaudithook(audit)
    return commands,loads,active


def execution_counts(report):
    compilers = report["toolchain_restoration"]["compilers"]
    counts = Counter()
    allowed = {row["path"] for row in report["tools"].values()}
    for key in ("core","views","disjoint"):
        allowed.add(compilers[key]["path"])
    for row in report["commands"]:
        path = Path(row["executable"])
        resolved = str(path.resolve() if path.is_absolute() else Path(shutil.which(str(path)) or "/nonexistent").resolve())
        require(resolved in allowed, ("unexpected process executable",resolved))
        for key in ("core","views","disjoint"):
            if resolved == compilers[key]["path"]:
                require(row["argv"] == [resolved] and row["environment_sha256"] ==
                        sha(json.dumps([["PATH",""]],separators=(",",":")).encode()),
                        "exact original empty-PATH stdin compiler")
                counts[key] += 1
    require(counts == {"core":3,"views":10,"disjoint":38}, ("actual complete compiler counts",dict(counts)))
    files = Counter()
    current = Counter()
    for row in report["native_library_loads"]:
        source = Path(row["origin"]["source"]["path"]).relative_to(ROOT).as_posix()
        function = row["origin"]["function"]
        if row["path"] is None:
            current[(source,function)] += 1
        else:
            files[row["path"]] += 1
    expected_files = {}
    for graph in report["graphs"].values():
        expected_files[str(Path(graph["directory"])/"gate.so")] = 1
        expected_files[graph["admission"]["linked"]["path"]] = 2
    require(dict(files) == expected_files, ("all native library requests",dict(files),expected_files))
    expected_current = {
        ("tests/hia_link_scalar_support.py","gate_call"):3,
        ("tests/hia_link_views_support.py","GuardedView.__init__"):63,
    }
    require(dict(current) == expected_current, ("all current-process library requests",dict(current)))
    return dict(subject_compiler_invocations=48,core_gate_compiler_invocations=3,
                total_hia_compiler_invocations=51,native_prelink_gate_calls=3,
                top_level_subject_calls=report["actual_subject_calls"],
                file_library_load_requests=sum(files.values()),
                current_process_library_requests=sum(current.values()),guest_executions=0,
                physical_frame_accesses=0,hardware_publications=0)


def checked_entries(linked,directory):
    path = Path(linked["path"])
    raw = path.read_bytes()
    require(sha(raw) == linked["shared_sha256"], "exact ordinary shared image")
    parsed = retained_reader.elf(raw)
    require(".rela.dyn" not in parsed["sections"] and ".rela.plt" not in parsed["sections"],
            "no dynamic subject relocation")
    library = C.CDLL(str(path))
    functions,bases = {},set()
    signatures = {
        reference.OWNED:[C.c_void_p,C.c_size_t]*3,
        reference.ABORT:[C.c_void_p,C.c_size_t]*2,
        reference.TABLES:[C.c_uint64,C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t],
        reference.HANDOFF:[C.c_void_p,C.c_size_t]*3,
    }
    for name,args in signatures.items():
        function = getattr(library,name)
        function.argtypes,function.restype = args,C.c_uint64
        bases.add(C.cast(function,C.c_void_p).value-parsed["symbols"][name]["value"])
        functions[name] = function
    require(len(bases) == 1,"all observed entries belong to one bound image")
    base = bases.pop()
    text = parsed["sections"][".text"]
    dump = directory/"loaded-text.bin"
    loaded = C.string_at(base+text["address"],text["size"])
    require(loaded == text["data"], "whole actually loaded ordinary text")
    dump.write_bytes(loaded)
    def check():
        require(path.read_bytes() == raw and
                C.string_at(base+text["address"],text["size"]) == loaded,
                "complete admitted/loaded text unchanged through all subject calls")
    check()
    return library,functions,check,dict(shared=identity(path),loaded_text=identity(dump),
        text_bytes=text["size"],text_sha256=sha(loaded),result_bits=64,
        public_entries=list(signatures),whole_text_observed=True)


def write_bytes(path,raw):
    with path.open("xb") as stream:
        stream.write(raw)
    return identity(path)


def execute_case(case,functions,check_text,directory):
    directory.mkdir()
    expected_steps = reference.sequence(case)
    roots,_ = reference.fixture(case)
    views_ = [views.GuardedView(raw,readonly=i == 0,guard_end=True,salt=0xB1+i)
              for i,raw in enumerate(roots)]
    receipt = dict(name=case.name,status="FAIL",source_fault=case.fault,steps=[],
                   planned=reference.describe(case),root_allocations=[],all_roots_continuously_owned=True)
    try:
        spans = [(view.address,view.address+view.length) for view in views_]
        require(all(a[1] <= b[0] or b[1] <= a[0] for i,a in enumerate(spans)
                    for b in spans[i+1:]), "all complete root address intervals disjoint")
        receipt["root_allocations"] = [dict(address=view.address,bytes=view.length,
            mapped_base=view.accessible_base,mapped_bytes=view.accessible_size,
            readonly=view.readonly,guard_end=view.guard_end) for view in views_]
        addresses = [view.address for view in views_]
        actual = {}
        last_after = None
        for index,expected in enumerate(expected_steps):
            action = expected["action"]
            if action in ("abort","handoff"):
                require(actual["owned"] == 0,"cleanup requires actual successful owned caller")
                require((action == "handoff") == (actual["tables"] == 0 and case.cleanup != "abort"),
                        "handoff/abort selected from actual complete table return")
            if action.endswith("after-handoff"):
                require(actual.get("handoff") == 0, "actual handoff precedes phase-two refusal")
            before = tuple(C.string_at(view.address,view.length) for view in views_)
            require(before == expected["before"], ("complete before roots",case.name,action))
            if last_after is not None:
                require(before == last_after, "no host overwrite between current native steps")
            stepdir = directory/f"{index:02d}-{action}"
            stepdir.mkdir()
            row = dict(action=action,export=expected["export"],status="FAIL",
                       subject_call_started=False,subject_call_returned=False,
                       before=write_bytes(stepdir/"roots-before.bin",b"".join(before)),
                       actual_root_addresses=addresses,lengths=expected["lengths"],
                       current_return=None)
            receipt["steps"].append(row)
            write_json(directory/"receipt.json",receipt)
            if action == "owned":
                args = [value for pair in zip(addresses,case.lengths,strict=True) for value in pair]
            elif action.startswith("tables"):
                row["current_return"] = actual["owned"]
                args = [actual["owned"],addresses[1],122880,addresses[2],522800]
            elif action.startswith("abort"):
                args = [addresses[1],122880,addresses[2],522800]
            else:
                require(action == "handoff","known native transition")
                args = [addresses[1]+40960,12288,addresses[1]+4096,4096,addresses[2],20480]
            check_text()
            row["subject_call_started"] = True
            write_json(directory/"receipt.json",receipt)
            status = int(functions[expected["export"]](*args))
            row["subject_call_returned"] = True
            row["actual_status"] = status
            actual[action] = status
            after = tuple(C.string_at(view.address,view.length) for view in views_)
            row["after"] = write_bytes(stepdir/"roots-after.bin",b"".join(after))
            require(status == expected["result"], ("actual full-width current return",case.name,action,status,expected["result"]))
            for root,(observed,wanted) in enumerate(zip(after,expected["after"],strict=True)):
                if observed != wanted:
                    first = next(i for i,(a,b) in enumerate(zip(observed,wanted,strict=True)) if a != b)
                    raise AssertionError(("complete independent root bytes",case.name,action,root,first,
                                          observed[first:first+16].hex(),wanted[first:first+16].hex()))
            memory = []
            for view,wanted in zip(views_,expected["after"],strict=True):
                checked = view.check(wanted)
                checked.pop("payload_hex",None)
                memory.append(checked)
            row.update(status="PASS",complete_roots_and_mappings=memory,
                       actual_observation_words=[reference.word(after[2],65536+8*i) for i in range(8)],
                       actual_lease_phase=reference.word(after[2],96),
                       actual_context_metadata_sha256=sha(after[1][4096:8192]),
                       complete_independent_bytes_matched=True)
            check_text()
            require([view.address for view in views_] == addresses, "same live allocations throughout")
            last_after = after
            write_json(directory/"receipt.json",receipt)
        receipt.update(status="PASS",actual_subject_calls=len(receipt["steps"]),
                       no_host_writes_between_calls=True,whole_buffers_compared_bytes=sum(reference.ROOT_BYTES),
                       native_return_not_inferred_from_observation=True)
        return receipt
    except BaseException as error:
        receipt["error"] = repr(error)
        raise
    finally:
        write_json(directory/"receipt.json",receipt)
        for view in reversed(views_):
            view.close()


def artifacts(output):
    rows = {}
    for path in sorted(output.rglob("*")):
        require(not path.is_symlink(), "no artifact symlink")
        if path.is_file() and path != output/"report.json":
            rows[path.relative_to(output).as_posix()] = identity(path)
        else:
            require(path.is_dir() or path == output/"report.json","regular artifact tree")
    return rows


def build_graph(output,label,objects,specs,core):
    directory = output/("graph-"+label)
    directory.mkdir()
    hashes = [objects[role]["object_sha256"] for role in ROLES]
    admission = prepare.unified.admit_and_link(core,directory,
        [Path(objects[role]["path"]) for role in ROLES],exported=reference.OWNED,
        expected_object_sha256=hashes)
    gate = admission["prelink"]
    require((gate["objects"],gate["records"],gate["relocations"],gate["code"],
             gate["object_capacity"],gate["linux_memfd_seals"]) == (22,53,28,0,24,15),
            "unchanged original 24-object native gate")
    linked = admission["linked"]
    require(gate["immutable_link_inputs"] is True and gate["complete_readonly_input_unchanged"] is True
            and linked["complete_loaded_text_unchanged"] is True
            and linked["admitted_objects_match_linked_objects"] is True
            and linked["native_observations"] == [], "original gate and full loaded-text observer")
    proof = full_text(objects,specs,linked["path"])
    same_json(proof["bindings"],linked["bindings"],"independent complete object binding")
    library,functions,check,image = checked_entries(linked,directory)
    row = dict(directory=str(directory),objects=objects,admission=admission,
               full_text=proof,loaded_image=image,stack=measure_stack(linked["path"]),
               source_fault=None if label == "primary" else label,
               ordinary_only=True,runtime_qualified=False)
    return row,(library,functions,check)


def qualify(args,output):
    report = dict(schema=SCHEMA,status="FAIL",source_root=str(ROOT),output=str(output),
        scope="ordinary native owned-input composition; production user capture remains unqualified",
        runtime_qualified=False,default_runtime_adopted=False,full_linux_acceptance="HOLD",
        physical_frame_accesses=0,guest_executions=0,hardware_publications=0,
        actual_subject_calls=0,graphs={},cases=[],commands=[],native_library_loads=[])
    active = None
    save = lambda: write_json(output/"report.json",report)
    save()
    try:
        report_path = args.toolchain_report
        require(report_path is not None and report_path.is_absolute() and report_path.name == "report.json",
                "absolute original toolchain restoration report")
        report["toolchain_report"] = identity(report_path)
        qualification = restored.verify(report_path.parent)
        report["toolchain_restoration"] = qualification
        specs = source_rows()
        paths = input_paths()
        sources = manifest(paths)
        owner_native.freeze_inputs(output,paths,sources)
        report["source_inputs"] = sources
        report["ownership_provider"] = compact_owner.source_binding()
        report["source_graph"] = [{k:v for k,v in spec.items() if k != "source"} for spec in specs]
        report["tools"] = tool_identities()
        report["reference_summary"] = reference.summary()
        write_json(output/"reference-plan.json",dict(schema=SCHEMA+".plan",
            summary=report["reference_summary"],cases=[reference.describe(case) for case in reference.cases()]))
        commands,loads,active = execution_receipts()
        report["commands"],report["native_library_loads"] = commands,loads
        objects = {}
        report["phase"] = "fresh-compile-22-ordinary-objects-with-constant-only-owner"
        save()
        for spec in specs:
            role,profile = spec["role"],spec["profile"]
            compiler = Path(qualification["compilers"][profile]["path"])
            directory = output/("compile-"+role)
            directory.mkdir()
            row = prepare.unified.strict.compile_twice(compiler,directory,role.replace("_","-"),spec["source"])
            row.update(profile=profile,compiler_path=str(compiler),compiler_argv=[str(compiler)],
                       compiler_environment={"PATH":""})
            object_binding(row,spec)
            objects[role] = row
            report["objects"] = objects
            save()
        graph,primary_runtime = build_graph(output,"primary",objects,specs,
                                           Path(qualification["compilers"]["core"]["path"]))
        report["graphs"]["primary"] = graph
        runtimes = {"primary":primary_runtime}
        for fault in author.FAULTS:
            fault_specs = source_rows(fault)
            compiler = Path(qualification["compilers"]["disjoint"]["path"])
            directory = output/("compile-control-"+fault)
            directory.mkdir()
            row = prepare.unified.strict.compile_twice(compiler,directory,"owned-control",fault_specs[0]["source"])
            row.update(profile="disjoint",compiler_path=str(compiler),compiler_argv=[str(compiler)],
                       compiler_environment={"PATH":""})
            object_binding(row,fault_specs[0])
            altered = dict(objects,owned=row)
            graph,runtime = build_graph(output,fault,altered,fault_specs,
                                       Path(qualification["compilers"]["core"]["path"]))
            report["graphs"][fault],runtimes[fault] = graph,runtime
            save()
        report["phase"] = "actual-current-return-composition"
        cases_dir = output/"cases"
        cases_dir.mkdir()
        for case in reference.cases():
            label = case.fault or "primary"
            library,functions,check = runtimes[label]
            observed = execute_case(case,functions,check,cases_dir/case.name)
            report["cases"].append(dict(name=case.name,graph=label,status="PASS",
                actual_subject_calls=observed["actual_subject_calls"],
                receipt=identity(cases_dir/case.name/"receipt.json")))
            report["actual_subject_calls"] += observed["actual_subject_calls"]
            save()
        require(report["actual_subject_calls"] == reference.summary()["top_level_native_calls"] == 55,
                "entire composed native matrix")
        for library,functions,check in runtimes.values():
            check()
        require(manifest(paths) == sources and input_paths() == paths,"entire source closure unchanged")
        require(tool_identities() == report["tools"],"host tools unchanged")
        require(identity(report_path) == report["toolchain_report"],"original restoration receipt unchanged")
        same_json(restored.verify(report_path.parent),qualification,"full compiler closure unchanged")
        report["execution_counts"] = execution_counts(report)
        report["artifacts"] = artifacts(output)
        report.update(status="PASS",phase="complete",ordinary_composition_qualified=True,
            current_owned_input_caller_qualified=True,terminal_tables_component_qualified=True,
            production_user_pointer_capture_qualified=False,physical_materializer_composition_qualified=False,
            complete_645840_byte_roots_compared_after_every_call=True,
            complete_inputs_tools_objects_loaded_text_unchanged=True,
            native_handoff_is_allocation_transfer_not_hardware_publication=True)
        return report
    except BaseException as error:
        report["error"] = repr(error)
        raise
    finally:
        if active is not None:
            active[0] = False
        save()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--toolchain-report",type=Path)
    parser.add_argument("--output",type=Path,required=True)
    parser.add_argument("--reference-only",action="store_true")
    args = parser.parse_args()
    require(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode,"use python3 -I -S -B")
    require(args.output.is_absolute(),"absolute fresh output")
    output = args.output.resolve()
    require(output != ROOT and ROOT not in output.parents and not output.exists(),"fresh output outside checkout")
    output.mkdir(parents=True)
    if args.reference_only:
        result = dict(schema=SCHEMA,status="REFERENCE_PLAN_ONLY",summary=reference.summary(),
            cases=[reference.describe(case) for case in reference.cases()],
            hia_compiler_invocations=0,native_subject_calls=0,guest_executions=0,
            runtime_qualified=False,full_linux_acceptance="HOLD")
        write_json(output/"report.json",result)
    else:
        result = qualify(args,output)
    print(json.dumps(dict(schema=result["schema"],status=result["status"],output=str(output),
                         runtime_qualified=False,full_linux_acceptance="HOLD"),sort_keys=True))


if __name__ == "__main__":
    main()
