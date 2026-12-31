#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Verify original compile evidence, sealed linkage and complete ordinary context-gate stack.

Only the fixed original objects are linked and decoded. No compiler, generated
library, native subject, guest or physical-memory transport is executed.
"""
from __future__ import annotations
import argparse
import ast
from dataclasses import dataclass
import fcntl
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
from types import SimpleNamespace

if sys.flags.optimize or not __debug__:
    raise SystemExit("Static qualification requires assertions")
sys.dont_write_bytecode=True
ROOT=Path(__file__).resolve().parents[1]
SCHEMA="heptakernel.disk-init-exec-bound-context-static-proof.v1"
ORDER=("bound","canonical")
EXPORTS={"bound":"native_disk_init_exec_bound_context_v1",
         "canonical":"native_disk_init_exec_live_context_v1"}
SOURCE_NAMES={"bound":"src/disk_init_exec_bound_context_v1.hepta",
              "canonical":"src/disk_init_exec_live_context_v1.hepta"}
CONTRACT_NAMES={"bound":"compatibility/disk-init-exec-bound-context-v1-abi.json",
                "canonical":"compatibility/disk-init-exec-live-context-v1-abi.json"}
OBJECT_PINS={
 "bound":(49280,"c4c276322ae501658cdd35ec6ba96e1e89f73287deb08e032a985170befb6de6"),
 "canonical":(15688,"8d48b793b993a19fb5c97cc954bb4ba899dc0a493d7c3a5520630367ebf3569d")}
COMPILER_SHA256="f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07"
LINKER_PADDING_BYTES=frozenset(bytes.fromhex(raw) for raw in (
 "90","6690","0f1f00","0f1f4000","0f1f440000","660f1f440000",
 "660f1f840000000000","662e0f1f840000000000"))
STACK_NODES = (
 "ENTER_TAIL","CONDITIONAL","ORDINARY","READ_ONLY","SP_NAMES","BP_NAMES","R12_NAMES",
 "REG64","ProofError","require","Instruction","decode","direct_target",
 "push_pop_register","immediate","_frame_access","Analyzer")

SOURCE_PINS={
 "compatibility/disk-init-boot-stack-abi.json": [
  2251,
  "a56f11dccf46619b02291ae567058284c8d0a8d7bd6e8bf86cc1b863d1134972"
 ],
 "compatibility/disk-init-exec-bound-context-v1-abi.json": [
  5541,
  "2eece5aaa6ab8431d3637d09f359b22d07589569c123291a6ecdcd5f80403301"
 ],
 "compatibility/disk-init-exec-live-context-v1-abi.json": [
  3923,
  "40b2ab19ad5349bac6376b314c00cec0cb4d2e91ce69860b8ef84fffdcd66721"
 ],
 "compatibility/disk-init-exec-path-reserve-v1-abi.json": [
  8044,
  "f56ed4215e8c74e64666cb39f75283019501d7e0bc3102da9f2cca3e3ffb1778"
 ],
 "src/disk_init_exec_bound_context_v1.hepta": [
  58965,
  "e1c63949ef473fdfad9e17526148af73bdd2c5e091800e862f0811922c24e50e"
 ],
 "src/disk_init_exec_commit_prepare_v1.hepta": [
  35782,
  "44b14bd7e0155040e12798e581f277f147c4bd6217d524ce11c21571600e00bb"
 ],
 "src/disk_init_exec_frame_bind_v1.hepta": [
  54685,
  "2aecd9d677994fbc4f083968bf3899cdf458f37cd93045cb1e4f7222e45fa549"
 ],
 "src/disk_init_exec_live_context_v1.hepta": [
  15313,
  "a2813a1dec9dc2f52b0cc5382f12866d35d5b3efb8738e09f29374891c36112e"
 ],
 "src/disk_init_exec_path_reserve_v1.hepta": [
  68610,
  "38b82cddb2e3ed8c0988cb5dd747d9c5810161c6a1324a34a2ede30c83b3a292"
 ],
 "tests/hia_link_scalar_support.py": [
  10416,
  "a2f723e13d85bb2bcde1e259cfce0cbbaa7e81c785eae24c1e6f73b0e6ee02c7"
 ],
 "tests/hia_link_views_support.py": [
  10537,
  "cc04bf8763a7c11aeaa4b9e7ef59e5c42d3ac9a066c28e1a0a2780afe2f7e455"
 ],
 "tools/author_disk_init_exec_bound_context_v1.py": [
  11790,
  "026147cfd07cc2004dd8e89b30eb5bd16e1deb9b4308451acc64878c3524eb92"
 ],
 "tools/author_disk_init_exec_live_context_v1.py": [
  8373,
  "cd144bcea591d0bc5452d8b804ec81cd48b01d4536e52e2b7c58d99c06c87469"
 ],
 "tools/build_disk_init_exec_frame_reserve_static_v1.py": [
  18994,
  "bfc584385e0100ae6f6be25faf2b34a6ab9f2f8baf765f8835c22a1ad43dc940"
 ],
 "tools/check_disk_init_boot_stack.py": [
  33004,
  "5a91d2da50399ad05544a6dc4bb3982d6e9255ecf958be374f3b9f6fe840b0bb"
 ]
}

def require(condition, message):
    if not condition:
        raise ValueError(message)

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def identity(path):
    path = Path(path)
    require(path == path.resolve(strict=True) and stat.S_ISREG(path.lstat().st_mode),
            "Canonical regular file required: " + str(path))
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=sha(raw),
                mode=stat.S_IMODE(path.stat().st_mode))

def checked(path, pin):
    before = identity(path)
    require((before["bytes"],before["sha256"]) == tuple(pin), "Pinned file differs: " + str(path))
    raw = Path(path).read_bytes()
    require(identity(path) == before, "File changed while reading")
    return raw,before

def json_bytes(value):
    return (json.dumps(value,indent=2,sort_keys=True,allow_nan=False)+"\n").encode()

def relative(value):
    p = PurePosixPath(value)
    require(isinstance(value,str) and value and str(p)==value and not p.is_absolute()
            and not any(x in (".","..") for x in p.parts), "Noncanonical member path")
    return Path(*p.parts)

def nodes(path,names,globals_,transcript):
    """Use exact original definitions; never import mixed native transports."""
    raw = Path(path).read_bytes()
    selected,details,wanted = [],[],set(names)
    for node in ast.parse(raw,filename=str(path)).body:
        labels = ([node.name] if isinstance(node,(ast.FunctionDef,ast.ClassDef)) else
                  [x.id for t in node.targets for x in ast.walk(t) if isinstance(x,ast.Name)]
                  if isinstance(node,ast.Assign) else [])
        if wanted.intersection(labels):
            require(set(labels)<=wanted and not any(isinstance(x,(ast.Import,ast.ImportFrom))
                    for x in ast.walk(node)), "Unadmitted selected definition")
            selected.append(node)
            start = min([node.lineno]+[d.lineno for d in getattr(node,"decorator_list",[])])
            segment = b"".join(raw.splitlines(keepends=True)[start-1:node.end_lineno])
            details.append(dict(names=labels,first_line=start,last_line=node.end_lineno,
                                bytes=len(segment),sha256=sha(segment),
                                ast_sha256=sha(ast.dump(node,include_attributes=False).encode())))
    require({x for row in details for x in row["names"]}==wanted,"Incomplete original closure")
    namespace = dict(globals_,__name__=__name__)
    exec(compile(ast.Module(body=selected,type_ignores=[]),str(path),"exec"),namespace)
    transcript.append(dict(source=identity(path),original_definitions=details,
                           complete_module_imported=False))
    return SimpleNamespace(**{name:namespace[name] for name in names})

def longest_path(entry, analyzer, spans, names):
    result = []
    for index, address in enumerate(entry["chain"]):
        matches = [row for (start, mode), row in analyzer.functions.items() if start == address]
        require(len(matches) == 1, "Ambiguous longest-path function mode")
        row = matches[0]
        target = entry["chain"][index + 1] if index + 1 < len(entry["chain"]) else None
        edges = [edge for edge in row["calls"] if edge["target"] == target and edge["bound"] == row["bytes"]]
        require(target is None or edges, "Longest-path edge is not bound")
        role = next(role for role, (lo, hi) in zip(ORDER, spans) if lo <= address < hi)
        result.append(dict(address=address, name=names.get(address, "native@" + hex(address)),
            object_role=role, object_offset=address - spans[ORDER.index(role)][0],
            transitive_bytes=row["bytes"], matching_calls=edges,
            contribution_bytes=edges[0]["caller_debt"] + 8 if edges else row["bytes"],
            call_return_bytes=8 if edges else 0))
    require(sum(row["contribution_bytes"] for row in result) == entry["bytes"], "Longest-path sum differs")
    return result

def check_linker_padding(instruction,spans):
    """Admit exact NOP bytes only when no byte overlaps a native object."""
    require(all(instruction.following<=lo or instruction.address>=hi for lo,hi in spans),
            "Padding instruction crosses an object boundary")
    require(instruction.raw in LINKER_PADDING_BYTES,
            "Non-padding instruction outside objects at "+hex(instruction.address)+
            ": "+instruction.raw.hex()+" "+instruction.operation+" "+instruction.operands)
    return dict(address=instruction.address,bytes=len(instruction.raw),
                raw_hex=instruction.raw.hex(),operation=instruction.operation,
                operands=instruction.operands)

def snapshot(root):
    found = {}
    for path in sorted(root.rglob("*")):
        require(not path.is_symlink(), "Input symlink refused")
        if path.is_file():
            found[str(path.relative_to(root))] = identity(path)
        else:
            require(path.is_dir(), "Input special file refused")
    return found


def compile_evidence(root, source_raw):
    observed = snapshot(root)
    expected = {"summary.json", "compiler-identity.json", "compiler.bin"}
    for role in ORDER:
        expected.add(role + "/" + role + ".o")
        for index in range(2):
            expected.update(role + "/compile-" + str(index) + "/" + name for name in
                            ("command.json", "exit.txt", "stdin.hepta", "stdout.bin", "stderr.bin"))
    require(set(observed) == expected, "Complete original compilation inventory differs")
    summary = json.loads((root / "summary.json").read_bytes())
    require(summary["status"] == "PASS" and summary["identical_pairs"] is True and
            type(summary["compiler_invocations"]) is int and summary["compiler_invocations"] == 4,
            "Four original identical source compilations required")
    for name in ("subject_executions", "guest_executions"):
        require(type(summary[name]) is int and summary[name] == 0, "Original compilation scope differs")
    compiler = json.loads((root / "compiler-identity.json").read_bytes())
    require((compiler["bytes"], compiler["sha256"], compiler["mode"]) ==
            (853923, COMPILER_SHA256, 0o755) and Path(compiler["path"]).is_absolute(),
            "Original selected disjoint compiler differs")
    raw, compiler_snapshot = checked(root / "compiler.bin", (853923, COMPILER_SHA256))
    require([row["role"] for row in summary["objects"]] == list(ORDER), "Original object order differs")
    results, directories = {}, set()
    for role, declared in zip(ORDER, summary["objects"], strict=True):
        source_name = SOURCE_NAMES[role]
        expected_source = source_raw[source_name]
        require(declared["source"] == source_name and
                (declared["source_bytes"], declared["source_sha256"]) == (len(expected_source), sha(expected_source)) and
                (declared["object_bytes"], declared["object_sha256"]) == OBJECT_PINS[role],
                "Original declared source or object differs: " + role)
        raw, obj = checked(root / role / (role + ".o"), OBJECT_PINS[role])
        require(len(declared["rows"]) == 2, "Paired compiler rows required")
        commands = []
        for index, recorded in enumerate(declared["rows"]):
            directory = root / role / ("compile-" + str(index))
            command = json.loads((directory / "command.json").read_bytes())
            require(command["argv"] == [compiler["path"]] and command["env"] == {"PATH": ""} and
                    command["timeout_seconds"] == 60 and Path(command["cwd"]).is_absolute(),
                    "Original compile command differs")
            directories.add(command["cwd"])
            require((directory / "exit.txt").read_bytes() == b"0\n" and
                    type(recorded["exit_code"]) is int and recorded["exit_code"] == 0 and
                    type(recorded["index"]) is int and recorded["index"] == index and recorded["role"] == role,
                    "Original compiler did not complete with exit zero")
            require((directory / "stdin.hepta").read_bytes() == expected_source,
                    "Complete original stdin differs: " + role)
            require((directory / "stdout.bin").read_bytes() == raw and
                    (directory / "stderr.bin").read_bytes() == b"" and
                    (recorded["stdout_bytes"], recorded["stdout_sha256"], recorded["stderr_bytes"]) ==
                    (len(raw), sha(raw), 0), "Complete original compiler streams differ: " + role)
            commands.append(dict(command=command, exit_code=0,
                files={name:identity(directory/name) for name in
                       ("command.json","exit.txt","stdin.hepta","stdout.bin","stderr.bin")}))
        results[role] = dict(object=obj, source=SOURCE_PINS[source_name], original_compiles=commands)
    require(len(directories) == 1, "Original compiler working directories differ")
    return dict(original_summary=summary, compiler_identity=compiler,
                compiler_snapshot=compiler_snapshot, objects=results, files=observed,
                complete_original_compiles=4, original_compiles_repeated=False)


def source_contracts(raws):
    def function(source, name):
        bodies = re.findall(rb"^fn " + name.encode() + rb"\([\s\S]*?^end\n", source, re.M)
        require(len(bodies) == 1, "One exact source function required: " + name)
        return bodies[0]
    contracts, helpers = {}, {}
    for role, expected_count in (("bound", 13), ("canonical", 7)):
        source = raws[SOURCE_NAMES[role]]
        contract_name = CONTRACT_NAMES[role]
        contract = json.loads(raws[contract_name])
        require(contract["source_sha256"] == sha(source) and contract["export"] == EXPORTS[role] and
                contract["parameters"] == ["u64","readbuf","readbuf"] and contract["result"] == "u64" and
                contract["machine_argument_words"] == 5 and contract["effects"] == ["read","trap"] and
                contract["exact_root_bytes"] == [122880,522800] and
                contract["runtime_qualified"] is False and contract["default_runtime_adopted"] is False,
                "Complete source contract differs: " + role)
        names = re.findall(rb"^fn (\w+)\(", source, re.M)
        require(len(names) == len(set(names)) == expected_count and
                all(token not in source for token in (b"mutbuf", b"buffer.store", b"buffer.fill", b"x86.")),
                "Read-only source function inventory differs")
        require(source.startswith(b"hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports(" +
                                  EXPORTS[role].encode() + b")\n"), "Exact source profile/export differs")
        contracts[role] = contract
    bound, canonical = raws[SOURCE_NAMES["bound"]], raws[SOURCE_NAMES["canonical"]]
    imported = ("import " + EXPORTS["canonical"] + "(u64,readbuf,readbuf) -> (u64) effects(read,trap)\n").encode()
    require(bound.count(b"\nimport ") == 1 and imported in bound and b"\nimport " not in canonical,
            "Complete ordinary source import differs")
    call = ('{"function":"' + EXPORTS["canonical"] + '"}').encode()
    require(bound.count(call) == 1, "Canonical source call must occur exactly once")
    entry = function(bound, EXPORTS["bound"]).splitlines()
    require(b"call(caller_status,context,workspace)" in entry[2] and call in entry[2],
            "Canonical provider must be the first source operation")
    binder = raws["src/disk_init_exec_frame_bind_v1.hepta"]
    for name, digest in contracts["bound"]["retained_helpers_inverse_sha256"].items():
        original = function(binder, name)
        mapped = name.replace("xb_", "ecb_").replace("kb_", "eck_")
        current = function(bound, mapped).replace(b"ecb_", b"xb_").replace(b"eck_", b"kb_")
        require(current == original and sha(original) == digest, "Original bound helper inverse differs: " + name)
        helpers[name] = dict(bytes=len(original), sha256=digest)
    require(len(helpers) == 10, "Ten complete inverse binder helpers required")
    parent = raws["src/disk_init_exec_commit_prepare_v1.hepta"]
    originals = {}
    for name, digest in contracts["canonical"]["retained_helpers"].items():
        original = function(parent, name)
        require(function(canonical, name) == original and sha(original) == digest,
                "Original canonical helper differs: " + name)
        originals[name] = dict(bytes=len(original), sha256=digest)
    require(len(originals) == 3, "Three complete original canonical helpers required")
    return dict(contracts=contracts, bound_inverse_helpers=helpers,
                canonical_original_helpers=originals, source_function_counts=dict(bound=13,canonical=7),
                canonical_call_count=1, canonical_called_first=True,
                source_semantics_review_only=True, author_generators_executed=False)


def execution_guard(linker, decoder, linked, scratch):
    calls, blocked, state = [], [], {"link_argv": None}
    pins = {"ld": identity(linker), "objdump": identity(decoder)}
    prefix = [str(decoder),"-D","-z","-w","-b","binary","-m","i386:x86-64",
              "-M","intel","--insn-width=16"]
    env_hash = lambda env: sha(json_bytes(sorted(dict(os.environ if env is None else env).items())))
    def observe(event, arguments):
        if event in ("ctypes.dlopen","ctypes.dlsym","mmap.__new__","os.system","os.exec",
                     "os.posix_spawnp") or event.startswith("socket."):
            blocked.append(dict(event=event))
            raise RuntimeError("Operation outside static link/stack scope: " + event)
        if event == "os.posix_spawn":
            executable, argv, environment = arguments
            try:
                require(calls and "posix_spawn_event" not in calls[-1] and
                        str(executable) == calls[-1]["executable"]["path"] and
                        list(map(str,argv)) == calls[-1]["argv"] and
                        env_hash(environment) == calls[-1]["environment_sha256"] and
                        identity(executable) == calls[-1]["executable"],
                        "Spawn differs from preceding static process request")
                calls[-1]["posix_spawn_event"] = event
            except BaseException:
                blocked.append(dict(event=event,executable=str(executable)))
                raise
            return
        if event != "subprocess.Popen":
            return
        executable, argv, cwd, environment = arguments
        argv = list(map(str,argv))
        try:
            require(cwd is None and environment is None, "Static process environment differs")
            if str(executable) == str(linker):
                role = "ld"
                require(not calls and argv == state["link_argv"] and len(argv) == 10 and
                        argv[:8] == [str(linker),"-shared","-Bsymbolic","--no-undefined",
                                     "-z","noexecstack","-o",str(linked)] and
                        all(re.fullmatch(r"/proc/self/fd/[0-9]+", path) for path in argv[8:]),
                        "Only complete sealed two-object linkage")
            else:
                role = "objdump"
                require(str(executable) == str(decoder) and len(calls) == 1 and calls[0]["role"] == "ld" and
                        len(argv) == 13 and argv[:11] == prefix and
                        re.fullmatch(r"--adjust-vma=[0-9]+", argv[11]), "Only one complete text decode")
                path = Path(argv[12])
                require(path.resolve().is_relative_to(scratch) and path.name == "text.bin",
                        "Decoder input is outside private scratch")
            require(identity(executable) == pins[role], "Static tool changed or unadmitted executable")
            row = dict(role=role, argv=argv, executable=pins[role], cwd=cwd,
                       environment_sha256=env_hash(environment))
            if role == "objdump":
                row["input"] = identity(Path(argv[12]))
            calls.append(row)
        except BaseException:
            blocked.append(dict(event=event,executable=str(executable)))
            raise
    sys.addaudithook(observe)
    return calls, blocked, state, pins


def sealed_link(objects, linker, linked, state, invoke):
    descriptors, rows = [], []
    mask = fcntl.F_SEAL_SEAL | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_GROW | fcntl.F_SEAL_WRITE
    require(mask == 15, "Expected immutable Linux memfd seal mask")
    try:
        for role in ORDER:
            payload = objects[role].read_bytes()
            fd = os.memfd_create("heptakernel-bound-context-" + role, os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
            descriptors.append(fd)
            offset = 0
            while offset < len(payload):
                count = os.write(fd, payload[offset:])
                require(count > 0, "Incomplete sealed input write")
                offset += count
            require(os.pread(fd, len(payload), 0) == payload, "Complete sealed snapshot differs")
            fcntl.fcntl(fd, fcntl.F_ADD_SEALS, mask)
            require(fcntl.fcntl(fd, fcntl.F_GET_SEALS) == mask, "Input snapshot is not fully sealed")
            rows.append(dict(role=role, bytes=len(payload), sha256=sha(payload), seals=mask,
                             descriptor_path="/proc/self/fd/" + str(fd)))
        argv = [str(linker),"-shared","-Bsymbolic","--no-undefined","-z","noexecstack","-o",str(linked),
                *[row["descriptor_path"] for row in rows]]
        state["link_argv"] = argv
        completed = invoke(argv, capture_output=True, pass_fds=tuple(descriptors), timeout=120, check=False)
        require(completed.returncode == 0 and completed.stdout == completed.stderr == b"",
                "Static linker did not complete cleanly")
        for fd, row in zip(descriptors, rows, strict=True):
            require(fcntl.fcntl(fd, fcntl.F_GET_SEALS) == mask and
                    sha(os.pread(fd,row["bytes"],0)) == row["sha256"], "Sealed input changed during linkage")
        return dict(argv=argv, sealed_inputs=rows, shared_library=identity(linked),
                    completed=True, returncode=completed.returncode)
    finally:
        for fd in reversed(descriptors):
            os.close(fd)


def ordinary_bind(objects, abi_reader):
    records = {role: abi_reader.abi_records(objects[role]) for role in ORDER}
    fields = ("name","kind","parameters","result","effects","register_words","calls","contract")
    expected = {
        "bound": [[EXPORTS["bound"],2,[1,6,6],1,10,5,0,1],
                  [EXPORTS["canonical"],1,[1,6,6],1,10,5,1,1]],
        "canonical": [[EXPORTS["canonical"],2,[1,6,6],1,10,5,0,1]]}
    for role in ORDER:
        observed = [[row[field] for field in fields] for row in records[role]]
        require(observed == expected[role], "Complete ordinary ABI differs: " + role)
    return dict(records=records, abi_records=3, ordinary_imports=1, external_rel32_calls=1,
                closed_exports=sorted(EXPORTS.values()), machine_argument_words=5,
                imported_and_exported_effects=10, generated_library_loaded=False)


def analyze(stack, scalar, linked, binding, decoder, candidate):
    parsed = scalar.elf(linked.read_bytes())
    text = parsed["sections"][".text"]
    spans = [(row["base"],row["base"]+row["bytes"]) for row in binding["objects"]]
    require(len(spans)==2 and spans[0][1]<=spans[1][0], "Complete object intervals overlap")
    symbols = {name:row["value"] for name,row in parsed["symbols"].items()}
    names = {symbols[name]:name for name in EXPORTS.values()}
    instructions = stack.decode(text["data"],text["address"],decoder)
    inside = {address for address in instructions if any(lo<=address<hi for lo,hi in spans)}
    padding = []
    for address,instruction in instructions.items():
        if address in inside:
            require(any(lo<=address and instruction.following<=hi for lo,hi in spans),
                    "Instruction crosses an object boundary")
        else:
            padding.append(check_linker_padding(instruction,spans))
    public, all_functions, reachable, traps = {}, {}, set(), set()
    for name in EXPORTS.values():
        analyzer = stack.Analyzer(instructions,spans,symbols,None,2**30)
        entry = analyzer.function(symbols[name])
        require(type(entry["return_sites"]) is int and entry["return_sites"]>0 and
                not analyzer.handoff_sites, "Ordinary export must return without hardware handoff")
        require(analyzer.decoded_reachable<=inside, "Reachable instruction outside native object text")
        maximum = entry["bytes"]+8
        required = maximum*3+4096
        public[name] = dict(entry_address=symbols[name],entry_bound_bytes=entry["bytes"],
            external_entry_return_bytes=8,maximum_invocation_bytes=maximum,required_stack_bytes=required,
            candidate_fits_raw_bound=maximum<=candidate,candidate_meets_margin=required<=candidate,
            candidate_margin_deficit_bytes=max(0,required-candidate),
            longest_path=longest_path(entry,analyzer,spans,names),
            reachable_functions=len(analyzer.functions),reachable_instructions=len(analyzer.decoded_reachable),
            direct_call_sites=sum(len(row["calls"]) for row in analyzer.functions.values()),
            synchronous_trap_sites=sorted(analyzer.trap_sites),complete_entry_reachable_instruction_coverage=True)
        reachable.update(analyzer.decoded_reachable)
        traps.update(analyzer.trap_sites)
        for key,row in analyzer.functions.items():
            if key in all_functions:
                require(all_functions[key]["analysis"]==row,"Independent export function analysis differs")
                all_functions[key]["entry_names"].append(name)
            else:
                all_functions[key]=dict(analysis=row,entry_names=[name])
    functions=[]
    for (address,mode),item in sorted(all_functions.items()):
        role=next(role for role,(lo,hi) in zip(ORDER,spans) if lo<=address<hi)
        functions.append(dict(item["analysis"],name=names.get(address,"native@"+hex(address)),
            object_role=role,object_offset=address-spans[ORDER.index(role)][0],
            reachable_from_exports=item["entry_names"]))
    require(len(functions)==22,"Actual complete graph must contain the twenty-two expected native functions")
    maximum_entry=max(public,key=lambda name:public[name]["maximum_invocation_bytes"])
    maximum,required=public[maximum_entry]["maximum_invocation_bytes"],public[maximum_entry]["required_stack_bytes"]
    return dict(entry_bounds=public,public_export_bounds=public,public_exports=list(EXPORTS.values()),
        maximum_public_export=maximum_entry,maximum_invocation_bytes=maximum,required_stack_bytes=required,
        candidate_fits_raw_bound=maximum<=candidate,candidate_meets_margin=required<=candidate,
        candidate_margin_deficit_bytes=max(0,required-candidate),
        longest_path=public[maximum_entry]["longest_path"],functions=functions,
        all_public_exports_analyzed=True,independent_export_analyses=2,
        all_export_reachable_functions=len(functions),all_export_reachable_instructions=len(reachable),
        all_export_direct_call_sites=sum(len(row["calls"]) for row in functions),
        decoded_instructions=len(instructions),unreachable_native_instructions=sorted(inside-reachable),
        complete_native_instruction_coverage=inside==reachable,
        complete_entry_reachable_instruction_coverage=True,
        linked_text_bytes=len(text["data"]),linked_text_sha256=sha(text["data"]),
        linker_padding=padding,linker_padding_instructions=len(padding),linker_padding_is_byte_bound=True,
        synchronous_trap_sites=sorted(traps),all_internal_return_addresses_included=True,
        indirect_calls=0,recursive_calls=0,unknown_reachable_instructions=0,
        unknown_stack_mutations=0,inconsistent_stack_merges=0,analysis_ceiling_bytes=2**30,
        maximum_is_across_independent_exports=True,entry_bounds_summed=False,
        function_boundaries_inferred_from_prologues=False,bound_includes_workspace_bytes=False)


def prove(evidence, output, candidate):
    evidence,output=evidence.absolute(),output.absolute()
    require(evidence==evidence.resolve(strict=True) and evidence.is_dir(),"Canonical compile evidence required")
    require(output==output.resolve() and not output.exists() and not output.is_relative_to(evidence) and
            not output.is_relative_to(ROOT),"Fresh output outside inputs and checkout required")
    require(type(candidate) is int and 16<=candidate<=2**30 and candidate%16==0,
            "Candidate must be a 16-byte multiple at most 1 GiB")
    output.mkdir(parents=True)
    report=dict(schema=SCHEMA,status="FAIL",candidate_bytes=candidate,candidate_only=True,
        scope="ordinary bound-context plus canonical live-context only; separate from the 21-object caller",
        compiler_invocations=0,subject_calls=0,generated_library_loads=0,physical_copy_executions=0,
        guest_executions=0,native_admission_gate_executions=0,runtime_qualified=False,
        default_runtime_adopted=False,full_linux_acceptance="HOLD",
        previous_stack_result_imported=False,original_compiles_repeated=False,
        twenty_one_object_graph_modified=False)
    calls,blocked,completed_processes=[],[],[]
    saved_temp=tempfile.tempdir
    try:
        source_raw,sources={},{}
        for name,pin in SOURCE_PINS.items():
            raw,row=checked(ROOT/name,pin)
            source_raw[name],sources[name]=raw,row
            path=output/"inputs/source"/name
            path.parent.mkdir(parents=True,exist_ok=True)
            path.write_bytes(raw)
        own=Path(__file__).resolve()
        sources["tools/check_disk_init_exec_bound_context_static_v1.py"]=identity(own)
        (output/"inputs/source/tools/check_disk_init_exec_bound_context_static_v1.py").write_bytes(own.read_bytes())
        report["checker_sources"]=sources
        report["source_contract_binding"]=source_contracts(source_raw)
        compile_info=compile_evidence(evidence,source_raw)
        report["original_compilation"]=compile_info
        for name,row in compile_info["files"].items():
            raw=(evidence/name).read_bytes()
            require((len(raw),sha(raw))==(row["bytes"],row["sha256"]),"Compile evidence changed before snapshot")
            path=output/"inputs/compile"/name
            path.parent.mkdir(parents=True,exist_ok=True)
            path.write_bytes(raw)
        objects={role:output/"inputs/compile"/role/(role+".o") for role in ORDER}
        report["original_compiler_invocations"]=4
        report["complete_original_input_count"]=len(compile_info["files"])
        policy=json.loads(source_raw["compatibility/disk-init-boot-stack-abi.json"])
        require((policy["minimum_capacity_multiple"],policy["additional_reserve_bytes"])==(3,4096),
                "Original stack margin policy differs")
        report["margin_policy"]=dict(minimum_capacity_multiple=3,additional_reserve_bytes=4096,
            reference=sources["compatibility/disk-init-boot-stack-abi.json"],
            existing_syscall_and_irq_capacity_bytes=262144,existing_fault_capacity_bytes=16384,
            boot_entry_preconditions_not_inherited=True)
        linker=Path(shutil.which("ld") or "").resolve(strict=True)
        decoder=Path(shutil.which("objdump") or "").resolve(strict=True)
        report["interpreter"]=identity(Path(sys.executable).resolve(strict=True))
        linked=output/"linked/exec-bound-context.so"
        linked.parent.mkdir()
        scratch=output/"decode-scratch"
        scratch.mkdir()
        tempfile.tempdir=str(scratch)
        calls,blocked,state,tools=execution_guard(linker,decoder,linked,scratch)
        report["tools"]=tools
        def invoke(*arguments,**options):
            argv=arguments[0] if arguments else options["args"]
            role="ld" if str(argv[0])==str(linker) else "objdump"
            def retain(name,value):
                if value is None:return dict(captured=False)
                require(isinstance(value,(str,bytes)),"Unexpected static process diagnostic type")
                raw=value.encode("utf-8") if isinstance(value,str) else value
                path=output/(role+"."+name+(".txt" if role=="objdump" else ".bin"))
                path.write_bytes(raw)
                return dict(captured=True,**identity(path))
            record=dict(role=role,argv=list(map(str,argv)),command_completed=False,returncode=None)
            completed_processes.append(record)
            try:
                done=subprocess.run(*arguments,**options)
            except (subprocess.CalledProcessError,subprocess.TimeoutExpired) as error:
                record.update(stdout=retain("stdout",error.stdout),stderr=retain("stderr",error.stderr),
                    status="TIMEOUT" if isinstance(error,subprocess.TimeoutExpired) else "ERROR",
                    error=repr(error),returncode=getattr(error,"returncode",None),
                    command_completed=not isinstance(error,subprocess.TimeoutExpired))
                if isinstance(error,subprocess.TimeoutExpired):
                    record["timeout_seconds"]=error.timeout
                raise
            except BaseException as error:
                record.update(status="ERROR",error=repr(error))
                raise
            record.update(status="COMPLETED",command_completed=True,returncode=done.returncode,
                stdout=retain("stdout",done.stdout),stderr=retain("stderr",done.stderr))
            return done
        closure=[]
        scalar=nodes(ROOT/"tests/hia_link_scalar_support.py",("elf",),dict(struct=struct),closure)
        abi=nodes(ROOT/"tests/hia_link_views_support.py",("abi_records",),
                  dict(Path=Path,struct=struct,elf=scalar.elf),closure)
        linked_reader=nodes(ROOT/"tools/build_disk_init_exec_frame_reserve_static_v1.py",("linked_bindings",),
            dict(Path=Path,struct=struct,sha=sha,original=SimpleNamespace(production=
                 SimpleNamespace(retained=SimpleNamespace(object_elf=scalar.elf)))),closure)
        stack=nodes(ROOT/"tools/check_disk_init_boot_stack.py",STACK_NODES,
            dict(dataclass=dataclass,re=re,struct=struct,subprocess=SimpleNamespace(run=invoke),
                 tempfile=tempfile,Path=Path),closure)
        report["original_function_closures"]=closure
        ordinary=ordinary_bind(objects,abi)
        report["ordinary_abi_binding"]=ordinary
        report["graph"]=sealed_link(objects,linker,linked,state,invoke)
        binding=linked_reader.linked_bindings(list(objects.values()),linked)
        require(len(binding["objects"])==2 and binding["closed_exports"]==sorted(EXPORTS.values()) and
                len(binding["objects"][0]["rel32"])==1 and not binding["objects"][1]["rel32"] and
                binding["objects"][0]["rel32"][0]["target"]==EXPORTS["canonical"],
                "Complete ordinary text, exports or external relocation binding differs")
        for role,row in zip(ORDER,binding["objects"],strict=True):
            require(row["object_sha256"]==OBJECT_PINS[role][1],"Linked object order differs")
        report.update(complete_linked_binding=binding,complete_native_text_binding=True,
                      complete_ordinary_abi_bound=True,abi_and_external_relocation_counts_equal=True)
        text=scalar.elf(linked.read_bytes())["sections"][".text"]["data"]
        (output/"linked-text.bin").write_bytes(text)
        report.update(analyze(stack,scalar,linked,binding,decoder,candidate))
        require(snapshot(evidence)==compile_info["files"],"Original compile evidence changed during proof")
        require(all(identity(row["path"])==row for row in sources.values()),"Proof source changed")
        require(all(identity(row["path"])==row for row in tools.values()) and
                identity(report["interpreter"]["path"])==report["interpreter"],"Static tool changed")
        require(len(calls)==len(completed_processes)==2 and [row["role"] for row in calls]==["ld","objdump"] and
                not blocked and all(row["command_completed"] and type(row["returncode"]) is int and
                row["returncode"]==0 for row in completed_processes),"Unexpected static process outcome")
        report.update(status="STATIC_STACK_PASS" if report["required_stack_bytes"]<=candidate else "MARGIN_INSUFFICIENT",
            complete_input_readback=True,original_compilation_evidence_unmodified=True,
            preconditions=[
              "The selected public entry executes synchronously with immutable code and exclusive stack ownership.",
              "The external caller aligns RSP to 16 bytes before CALL; its return address costs 8 bytes.",
              "The 122880-byte live context and 522800-byte private workspace are external resident stable roots.",
              "The exact successful six-frame producer return and same unique PRIVATE_READY lease remain authoritative.",
              "Exclusion persists through this observation and any future original handoff or terminal.",
              "No exception, IRQ, NMI, concurrent CPU/DMA mutation or asynchronous consumer uses this stack."],
            limitations=[
              "Both exports are analyzed independently; the aggregate is their maximum and does not sum invocations.",
              "This graph is separate from the completed 21-object pathname caller and the joint eight-frame owner.",
              "All object bytes, ordinary ABI records, rel32 targets and decoded text are bound; unreachable bytes are reported.",
              "UD2 path debt is included through the trap; actual exception delivery and handler frames are excluded.",
              "The 65536 candidate is a standalone diagnostic, not the configured syscall or IRQ stack capacity.",
              "The independent 16384-byte fault stack and all surrounding syscall/terminal frames remain unqualified.",
              "This proves static stack depth and local stack references, not arbitrary memory safety or compiler correctness.",
              "No generated object, library or export is loaded or called; there is no runtime/default adoption."])
    except BaseException as error:
        report["error"]=repr(error)
        raise
    finally:
        tempfile.tempdir=saved_temp
        report["static_tool_invocations"],report["blocked_operations"]=calls,blocked
        report["completed_static_processes"]=completed_processes
        report["artifacts"]={str(path.relative_to(output)):identity(path)
                             for path in sorted(output.rglob("*")) if path.is_file()}
        (output/"report.json").write_bytes(json_bytes(report))
    return report


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compile-evidence","--evidence-root",dest="compile_evidence",type=Path,required=True)
    parser.add_argument("--output",type=Path,required=True)
    parser.add_argument("--candidate-bytes",type=int,required=True)
    args=parser.parse_args()
    result=prove(args.compile_evidence,args.output,args.candidate_bytes)
    print(json.dumps({key:result[key] for key in
        ("schema","status","candidate_bytes","maximum_invocation_bytes","required_stack_bytes",
         "maximum_public_export","all_export_reachable_functions","all_export_reachable_instructions",
         "complete_input_readback","runtime_qualified","default_runtime_adopted")},sort_keys=True))
    return 0 if result["status"]=="STATIC_STACK_PASS" else 1


if __name__=="__main__":
    raise SystemExit(main())
