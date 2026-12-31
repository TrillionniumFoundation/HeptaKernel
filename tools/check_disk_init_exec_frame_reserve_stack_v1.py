#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read-only complete per-entry stack proof for the two-object six-frame graph."""
from __future__ import annotations
import argparse
import ast
from dataclasses import dataclass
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
    raise SystemExit("Static frame stack qualification requires assertions")
sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
SCHEMA = "heptakernel.disk-init-exec-frame-reserve-stack-proof.v1"
ORDER = ("owner", "pages")
ENTRIES = ("native_disk_init_exec_frame_reserve_v1",
           "native_disk_init_exec_frame_abort_v1",
           "native_disk_init_exec_frame_handoff_v1")
PROVIDER = "native_disk_init_pmm_pages"
COMPILERS = {
 "core":"87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54",
 "kernel":"b19fe9a9388a8f1fee38dda4549a7728ec88265d6cc51a571737afeb7e190a78",
 "views":"58c29b2e61579f436b1231e89a1eb81b5cfa1fcf6036938f7fdb74e37781a3c4",
 "disjoint":"f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07",
 "user-views":"8451ca285c6eba5f79db672b3ed110d23ccec55d3ebf9807545d555f08397d5a"}
CHECKER_PINS = {
 "tools/check_disk_init_boot_stack.py":
  (33004,"5a91d2da50399ad05544a6dc4bb3982d6e9255ecf958be374f3b9f6fe840b0bb"),
 "compatibility/disk-init-boot-stack-abi.json":
  (2251,"a56f11dccf46619b02291ae567058284c8d0a8d7bd6e8bf86cc1b863d1134972")}
READER_PINS = {
 "tests/hia_link_scalar_support.py":
  (10416,"a2f723e13d85bb2bcde1e259cfce0cbbaa7e81c785eae24c1e6f73b0e6ee02c7"),
 "tests/disk_init_production_exec_capture_v1_build_support.py":
  (15236,"2f8c4b1aa77d0f20e5b16302376df32b36ace44a3015a678e1b57234c7dddf5f"),
 "tests/hia_link_views_support.py":
  (10537,"cc04bf8763a7c11aeaa4b9e7ef59e5c42d3ac9a066c28e1a0a2780afe2f7e455"),
 "tools/build_disk_init_exec_frame_reserve_static_v1.py":
  (18994,"bfc584385e0100ae6f6be25faf2b34a6ab9f2f8baf765f8835c22a1ad43dc940"),
 "tools/author_disk_init_exec_frame_reserve_v1.py":
  (19569,"847d59ab4c95b06a13dd0dddb86f06dd762aa60df52429ffd24f2b3e35e74375"),
 "src/disk_init_exec_frame_reserve_v1.hepta":
  (65227,"d87037126a07480dcf421fa51503a9de2ff29073f4180a66058d2e0cde2a6b80"),
 "compatibility/disk-init-exec-frame-reserve-v1-abi.json":
  (6042,"47ea2dba4a1621b08beab35d9a6deb8d8b3eb7c08d1f841d9308d4d56128886f"),
 "src/disk_init_user_memory_claim.hepta":
  (59644,"5d510657da01d8b5471dea7729cb26bb75f3b9868631af27420aadac418746d7"),
 "src/pmm_multi_arena.hepta":
  (64581,"d54243169f450fcec9ebb4dc374a20a8c2ff31cdff49ec654c249786dbf7625c"),
 "tests/disk_init_pmm_build_support.py":
  (12099,"d06c30015d01f907bd715d7c97cbbc4b17a24ec45ffa7b5fcb593d887b4bb608")}
STACK_NODES = (
 "ENTER_TAIL","CONDITIONAL","ORDINARY","READ_ONLY","SP_NAMES","BP_NAMES","R12_NAMES",
 "REG64","ProofError","require","Instruction","decode","direct_target",
 "push_pop_register","immediate","_frame_access","Analyzer")
LINKER_PADDING_BYTES = frozenset(bytes.fromhex(raw) for raw in (
 "90","6690","0f1f00","0f1f4000","0f1f440000","660f1f440000",
 "660f1f840000000000","662e0f1f840000000000"))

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


def decoder_guard(decoder,scratch):
    calls,blocked = [],[]
    pinned = identity(decoder)
    prefix = [str(decoder),"-D","-z","-w","-b","binary","-m","i386:x86-64",
              "-M","intel","--insn-width=16"]
    env_hash = lambda env: sha(json_bytes(sorted(dict(os.environ if env is None else env).items())))
    def observe(event,args):
        if event in ("ctypes.dlopen","ctypes.dlsym","mmap.__new__","os.system","os.exec",
                     "os.posix_spawnp") or event.startswith("socket."):
            blocked.append(dict(event=event))
            raise RuntimeError("Operation outside read-only stack scope: "+event)
        if event=="os.posix_spawn":
            executable,argv,environment = args
            try:
                require(len(calls)==1 and "posix_spawn_event" not in calls[0] and
                        str(executable)==str(decoder) and list(map(str,argv))==calls[0]["argv"] and
                        env_hash(environment)==calls[0]["environment_sha256"] and
                        identity(decoder)==pinned, "Spawn differs from preceding decoder request")
                calls[0]["posix_spawn_event"] = event
            except BaseException:
                blocked.append(dict(event=event,executable=str(executable)))
                raise
            return
        if event!="subprocess.Popen":
            return
        executable,argv,cwd,env = args
        argv = list(map(str,argv))
        try:
            require(str(executable)==str(decoder) and identity(decoder)==pinned,
                    "Unadmitted executable")
            require(len(argv)==13 and argv[:11]==prefix and
                    re.fullmatch(r"--adjust-vma=[0-9]+",argv[11]), "Decoder command differs")
            p = Path(argv[12])
            require(p.resolve().is_relative_to(scratch) and p.name=="text.bin" and
                    cwd is None and env is None and not calls, "Decoder scope differs")
            calls.append(dict(argv=argv,decoder=pinned,input=identity(p),cwd=cwd,
                              environment_sha256=env_hash(env)))
        except BaseException:
            blocked.append(dict(event=event,executable=str(executable)))
            raise
    sys.addaudithook(observe)
    return calls,blocked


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



def inventory(root):
    receipt = identity(root / "report.json")
    raw = (root / "report.json").read_bytes()
    require(identity(root / "report.json") == receipt, "Original report changed while reading")
    original = json.loads(raw)
    require(original["schema"] == "heptakernel.disk-init-exec-frame-reserve-static-link.v1" and
            original["status"] == "STATIC_LINKED", "Completed original frame build required")
    require(original["source_inputs"] and original["artifacts"] and
            original["complete_source_readback"] is True and
            original["complete_native_text_and_metadata_bound"] is True, "Complete original inventory required")
    old = Path(original["output"])
    require(old.is_absolute(), "Original output must be absolute")
    observed = {}
    for name, row in original["artifacts"].items():
        member = relative(name)
        require(Path(row["path"]) == old / member, "Artifact outside original output")
        _, observed[name] = checked(root / member, (row["bytes"], row["sha256"]))
    found = set()
    for path in root.rglob("*"):
        require(not path.is_symlink(), "Evidence symlink refused")
        if path.is_file():
            found.add(str(path.relative_to(root)))
        else:
            require(path.is_dir(), "Evidence special file refused")
    require(found == set(observed) | {"report.json"}, "Extra or missing evidence file")
    for name, row in original["source_inputs"].items():
        relative(name)
        seen = observed["inputs/" + name]
        require((seen["bytes"], seen["sha256"]) == (row["bytes"], row["sha256"]),
                "Frozen complete source differs")
    require(set(original["objects"]) == set(ORDER) and
            original["compiler_invocations"] == original["compiler_launch_requests"] == 4 and
            not original["blocked_operations"] and original["graph"]["object_order"] == list(ORDER),
            "Original two-object compilation differs")
    require(original["runtime_qualified"] is False and original["default_runtime_adopted"] is False,
            "Unexpected runtime qualification")
    for profile, digest in COMPILERS.items():
        require(original["toolchain_qualification"]["compilers"][profile]["sha256"] == digest,
                "Original selected compiler identity differs")
    for field in ("subject_calls","generated_library_loads","guest_executions",
                  "physical_copy_executions","native_admission_gate_executions"):
        require(type(original[field]) is int and original[field] == 0, "Original execution scope differs: " + field)
    return original, receipt, observed


def compile_inputs(root, original, objects, scalar):
    old = Path(original["output"])
    original_pmm = (root / "inputs/src/pmm_multi_arena.hepta").read_bytes()
    head, body = original_pmm.split(b"\n", 1)
    require(head == b"hia-asm.v1 hepta.hia.program.v8 selfhost_elf" and
            body.count(b"fn pmm_multi_arena(") == 1, "Original PMM public definition differs")
    adapted = (b"hia-asm.v1 hepta.hia.program.link-views.v1 selfhost_elf\n"
               b"exports(native_disk_init_pmm_pages)\n" +
               body.replace(b"fn pmm_multi_arena(", b"fn native_disk_init_pmm_pages(", 1))
    expected = {"owner": (root / "inputs/src/disk_init_exec_frame_reserve_v1.hepta").read_bytes(),
                "pages": adapted}
    require(original["graph"]["object_paths"] == [original["objects"][role]["path"] for role in ORDER] and
            original["graph"]["object_sha256"] == [original["objects"][role]["object_sha256"] for role in ORDER],
            "Graph object and digest vectors differ")
    result = {}
    for role, path in objects.items():
        row, raw = original["objects"][role], path.read_bytes()
        require(sha(raw) == row["object_sha256"], "Complete object differs: " + role)
        source = root / Path(row["source"]["path"]).relative_to(old)
        require(source.read_bytes() == expected[role] and row["source_sha256"] == sha(expected[role]),
                "Complete compiler stdin differs: " + role)
        profile = "disjoint" if role == "owner" else "views"
        require(row["compiler"]["sha256"] == row["compiler_sha256"] == COMPILERS[profile] and
                row["identical_compiles"] == 2 and row["actual_entry_calls"] == 0, "Compiler profile differs")
        text = scalar.elf(raw)["sections"][".text"]["data"]
        require((len(text), sha(text)) == (row["text_bytes"], row["text_sha256"]),
                "Original whole object text differs")
        streams = []
        require(len(row["compile_outputs"]) == 2, "Two complete compiler streams required")
        for index in range(2):
            stdout = path.parent / (role + ".compile-" + str(index) + ".stdout")
            stderr = path.parent / (role + ".compile-" + str(index) + ".stderr")
            require(stdout.read_bytes() == raw and stderr.read_bytes() == b"", "Compiler streams differ")
            declared = row["compile_outputs"][index]
            require(Path(declared["path"]) == old / stdout.relative_to(root) and
                    (declared["bytes"], declared["sha256"]) == (len(raw), sha(raw)),
                    "Declared compiler stream differs")
            streams.append(dict(stdout=identity(stdout), stderr=identity(stderr)))
        result[role] = dict(object=identity(path), source=identity(source), compiler_profile=profile,
                            compiler_sha256=COMPILERS[profile], paired_original_streams=streams)
    launches = [row for row in original["build_tool_invocations"] if row["compiler"]]
    require(len(launches) == 4, "Four compiler launches required")
    for launch, role in zip(launches, ("owner","owner","pages","pages")):
        compiler = original["objects"][role]["compiler"]
        require(launch["argv"] == [compiler["path"]] and launch["environment"] == {"PATH": ""} and
                launch["cwd"] is None and launch["executable"] == compiler,
                "Recorded compiler command differs")
    return result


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


def prove(root, output, candidate):
    root, output = root.absolute(), output.absolute()
    require(root == root.resolve(strict=True) and root.is_dir(), "Canonical evidence root required")
    require(output == output.resolve() and not output.exists() and not output.is_relative_to(root)
            and not output.is_relative_to(ROOT), "Fresh output outside checkout and evidence required")
    require(type(candidate) is int and 16 <= candidate <= 2**30 and candidate % 16 == 0,
            "Candidate must be a 16-byte multiple at most 1 GiB")
    output.mkdir(parents=True)
    report = dict(schema=SCHEMA, status="FAIL", scope="three standalone entries in the actual two-object frame graph",
        candidate_only=True, candidate_bytes=candidate, compiler_invocations=0,
        generated_library_loads=0, subject_calls=0, physical_copy_executions=0, guest_executions=0,
        runtime_qualified=False, default_runtime_adopted=False, full_linux_acceptance="HOLD",
        previous_stack_result_imported=False, entry_bounds_summed=False)
    calls, blocked = [], []
    saved_temp = tempfile.tempdir
    try:
        original, receipt, observed = inventory(root)
        report["original_report"] = receipt
        report["input_readback"] = dict(source_count=len(original["source_inputs"]),
                                        artifact_count=len(observed), artifacts=observed)
        sources = {}
        for namespace, base, pins in (("", ROOT, CHECKER_PINS), ("original/", root / "inputs", READER_PINS)):
            for name, pin in pins.items():
                raw, row = checked(base / name, pin)
                sources[namespace + name] = row
                target = output / "inputs" / (namespace + name)
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(raw)
        own = Path(__file__).resolve()
        sources["tools/check_disk_init_exec_frame_reserve_stack_v1.py"] = identity(own)
        (output / "inputs/tools/check_disk_init_exec_frame_reserve_stack_v1.py").write_bytes(own.read_bytes())
        report["checker_sources"] = sources
        policy = json.loads((ROOT / "compatibility/disk-init-boot-stack-abi.json").read_bytes())
        require((policy["minimum_capacity_multiple"], policy["additional_reserve_bytes"]) == (3, 4096),
                "Original margin policy changed")
        report["margin_policy"] = dict(minimum_capacity_multiple=3, additional_reserve_bytes=4096,
            reference=sources["compatibility/disk-init-boot-stack-abi.json"],
            existing_syscall_and_irq_capacity_bytes=262144, existing_fault_capacity_bytes=16384,
            boot_entry_preconditions_not_inherited=True)
        decoder = Path(shutil.which("objdump") or "").resolve(strict=True)
        report["decoder"] = identity(decoder)
        report["interpreter"] = identity(Path(sys.executable).resolve(strict=True))
        scratch = output / "decode-scratch"
        scratch.mkdir()
        tempfile.tempdir = str(scratch)
        calls, blocked = decoder_guard(decoder, scratch)
        def retained_run(*args, **kwargs):
            try:
                completed = subprocess.run(*args, **kwargs)
            except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
                streams = {}
                for name, value in (("stdout", error.stdout), ("stderr", error.stderr)):
                    if value is None:
                        streams[name] = dict(captured=False)
                    else:
                        require(isinstance(value, (str, bytes)), "Unexpected decoder diagnostic type")
                        raw = value.encode("utf-8") if isinstance(value, str) else value
                        path = output / ("objdump." + name + ".txt")
                        path.write_bytes(raw)
                        streams[name] = dict(captured=True, **identity(path))
                report["failed_decoder_streams"] = streams
                report["decoder_exit_code"] = error.returncode if isinstance(error, subprocess.CalledProcessError) else None
                report["decoder_completed"] = not isinstance(error, subprocess.TimeoutExpired)
                if isinstance(error, subprocess.TimeoutExpired):
                    report["decoder_timeout_seconds"] = error.timeout
                raise
            for name in ("stdout","stderr"):
                value = getattr(completed, name)
                require(isinstance(value, str), "Original text-mode decoder required")
                (output / ("objdump." + name + ".txt")).write_bytes(value.encode("utf-8"))
            report["decoder_exit_code"], report["decoder_completed"] = completed.returncode, True
            return completed
        closure = []
        stack = nodes(ROOT / "tools/check_disk_init_boot_stack.py", STACK_NODES,
            dict(dataclass=dataclass, re=re, struct=struct, subprocess=SimpleNamespace(run=retained_run),
                 tempfile=tempfile, Path=Path), closure)
        scalar = nodes(root / "inputs/tests/hia_link_scalar_support.py", ("elf",), dict(struct=struct), closure)
        abi_reader = nodes(root / "inputs/tests/hia_link_views_support.py", ("abi_records",),
            dict(Path=Path, struct=struct, elf=scalar.elf), closure)
        binder = nodes(root / "inputs/tools/build_disk_init_exec_frame_reserve_static_v1.py",
            ("bind_abi", "linked_bindings"),
            dict(Path=Path, ORDER=ORDER, EXPORTS=ENTRIES, PROVIDER=PROVIDER, require=require,
                 struct=struct, sha=sha, original=SimpleNamespace(production=SimpleNamespace(
                     abi_records=abi_reader.abi_records, retained=SimpleNamespace(object_elf=scalar.elf)))), closure)
        report["original_function_closures"] = closure
        old = Path(original["output"])
        objects = {role: root / Path(original["objects"][role]["path"]).relative_to(old) for role in ORDER}
        report["complete_compile_inputs"] = compile_inputs(root, original, objects, scalar)
        linked = root / Path(original["graph"]["shared_library"]["path"]).relative_to(old)
        image = original["graph"]["shared_library"]
        require((identity(linked)["bytes"], identity(linked)["sha256"]) == (image["bytes"], image["sha256"]),
                "Complete linked image differs")
        binding = binder.linked_bindings(list(objects.values()), linked)
        require(binding == original["graph"]["linked_text_and_metadata"] and
                len(binding["objects"]) == 2 and sum(len(row["rel32"]) for row in binding["objects"]) == 1,
                "Complete original two-object binding differs")
        mapped = {role: dict(original["objects"][role], path=str(path)) for role, path in objects.items()}
        abi = binder.bind_abi(mapped)
        require(abi == original["graph"]["ordinary_abi_binding"], "Complete ordinary ABI differs")
        expected_exports = set(ENTRIES) | {PROVIDER}
        require(set(binding["closed_exports"]) == expected_exports, "Complete public export inventory differs")
        for role in ORDER:
            require(original["objects"][role]["abi"] == abi["records"][role], "Original object ABI differs")
        report.update(complete_linked_binding=binding, ordinary_abi_binding=abi,
                      complete_native_text_binding=True, complete_ordinary_abi_bound=True)
        parsed = scalar.elf(linked.read_bytes())
        text = parsed["sections"][".text"]
        (output / "linked-text.bin").write_bytes(text["data"])
        spans = [(row["base"], row["base"] + row["bytes"]) for row in binding["objects"]]
        require(all(a[1] <= b[0] for a, b in zip(spans, spans[1:])), "Object text spans overlap")
        symbols = {name: row["value"] for name, row in parsed["symbols"].items()}
        names = {symbols[name]: name for name in expected_exports}
        instructions = stack.decode(text["data"], text["address"], decoder)
        inside = {address for address in instructions if any(lo <= address < hi for lo, hi in spans)}
        padding = []
        for address, instruction in instructions.items():
            if address in inside:
                require(any(lo <= address and instruction.following <= hi for lo, hi in spans),
                        "Instruction crosses an object boundary")
            else:
                padding.append(check_linker_padding(instruction, spans))
        entries, all_functions, union, traps = {}, {}, set(), set()
        for name in (*ENTRIES, PROVIDER):
            analyzer = stack.Analyzer(instructions, spans, symbols, None, 2**30)
            entry = analyzer.function(symbols[name])
            require(entry["return_sites"] > 0 and not analyzer.handoff_sites, "Ordinary entry return differs")
            require(analyzer.decoded_reachable <= inside, "Reachable instruction outside native text")
            maximum = entry["bytes"] + 8
            required = maximum * 3 + 4096
            entries[name] = dict(entry_address=symbols[name], entry_bound_bytes=entry["bytes"],
                external_entry_return_bytes=8, maximum_invocation_bytes=maximum, required_stack_bytes=required,
                candidate_fits_raw_bound=maximum <= candidate, candidate_meets_margin=required <= candidate,
                candidate_margin_deficit_bytes=max(0, required - candidate),
                longest_path=longest_path(entry, analyzer, spans, names),
                reachable_functions=len(analyzer.functions), reachable_instructions=len(analyzer.decoded_reachable),
                direct_call_sites=sum(len(row["calls"]) for row in analyzer.functions.values()),
                synchronous_trap_sites=sorted(analyzer.trap_sites),
                complete_entry_reachable_instruction_coverage=True)
            union.update(analyzer.decoded_reachable)
            traps.update(analyzer.trap_sites)
            for key, row in analyzer.functions.items():
                if key in all_functions:
                    require(all_functions[key]["analysis"] == row, "Function bound differs across entry analyses")
                    all_functions[key]["entry_names"].append(name)
                else:
                    all_functions[key] = dict(analysis=row, entry_names=[name])
        functions = []
        for (address, mode), item in sorted(all_functions.items()):
            role = next(role for role, (lo, hi) in zip(ORDER, spans) if lo <= address < hi)
            functions.append(dict(item["analysis"], name=names.get(address, "native@" + hex(address)),
                object_role=role, object_offset=address - spans[ORDER.index(role)][0],
                reachable_from_exports=item["entry_names"]))
        owner_max = max(ENTRIES, key=lambda name: entries[name]["maximum_invocation_bytes"])
        maximum, required = entries[owner_max]["maximum_invocation_bytes"], entries[owner_max]["required_stack_bytes"]
        report.update(entry_bounds={name: entries[name] for name in ENTRIES},
            provider_export_bound=entries[PROVIDER], maximum_owner_entry=owner_max,
            maximum_invocation_bytes=maximum, required_stack_bytes=required,
            candidate_fits_raw_bound=maximum <= candidate, candidate_meets_margin=required <= candidate,
            candidate_margin_deficit_bytes=max(0, required - candidate),
            all_internal_return_addresses_included=True, longest_path=entries[owner_max]["longest_path"],
            functions=functions, decoded_instructions=len(instructions),
            complete_entry_reachable_instruction_coverage=True, complete_native_instruction_coverage=union == inside,
            all_public_exports_analyzed=True, public_exports=sorted(expected_exports),
            all_export_reachable_functions=len(functions), all_export_reachable_instructions=len(union),
            unreachable_native_instructions=sorted(inside - union), linked_text_bytes=len(text["data"]),
            linked_text_sha256=sha(text["data"]), linker_padding=padding,
            linker_padding_instructions=len(padding), linker_padding_is_byte_bound=True,
            synchronous_trap_sites=sorted(traps), indirect_calls=0, recursive_calls=0,
            unknown_reachable_instructions=0, unknown_stack_mutations=0, inconsistent_stack_merges=0,
            analysis_ceiling_bytes=2**30, function_boundaries_inferred_from_prologues=False,
            bound_includes_workspace_bytes=False,
            preconditions=[
              "One selected entry executes synchronously with intact code and exclusive stack ownership.",
              "The external caller aligns RSP to 16 bytes before CALL; the external return address costs 8 bytes.",
              "The original admitted pool, current metadata, root extents and disjoint ownership contracts hold.",
              "The entire reserve-to-abort-or-terminal interval has a single nonreentrant BSP owner.",
              "The authoritative work root is a caller-maintained linear lease; copies are not additional authority.",
              "No exception, IRQ, NMI, reentrant invocation or asynchronous user consumes this stack."],
            limitations=[
              "The three owner entry bounds are separate, and are never summed as if their calls were nested.",
              "The PMM public export is separately analyzed for complete native export coverage.",
              "This proves stack depth and local stack references, not compiler correctness or arbitrary memory safety.",
              "UD2 terminates a synchronous modeled path; fault-handler stack consumption remains unqualified.",
              "The 20,480-byte work, 12,288-byte pool and 4,096-byte metadata roots are external storage.",
              "Authoritative phase 2 blocks abort; a forbidden copy of an old phase-1 lease is not globally revoked.",
              "No live exec caller, physical materialization, shadow-table owner or terminal completion is established.",
              "The 65,536-byte diagnostic does not describe the configured syscall/IRQ stack.",
              "Candidate evaluation changes no kernel stack budget or default runtime."])
        before = dict(observed, **{"report.json": receipt})
        require(all(identity(root / name) == row for name, row in before.items()), "Original evidence changed")
        require(all(identity(row["path"]) == row for row in sources.values()), "Checker source changed")
        require(identity(decoder) == report["decoder"] and
                identity(report["interpreter"]["path"]) == report["interpreter"], "Read-only analysis tool changed")
        require(len(calls) == 1 and not blocked, "Unexpected execution request")
        report.update(status="STATIC_STACK_PASS" if required <= candidate else "MARGIN_INSUFFICIENT",
                      complete_input_readback=True, original_static_build_unmodified=True)
    except BaseException as error:
        report["error"] = repr(error)
        raise
    finally:
        tempfile.tempdir = saved_temp
        report["decoder_invocations"], report["blocked_operations"] = calls, blocked
        report["artifacts"] = {str(path.relative_to(output)): identity(path)
            for path in sorted(output.rglob("*")) if path.is_file()}
        (output / "report.json").write_bytes(json_bytes(report))
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence-root", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--candidate-bytes", type=int, required=True)
    args = parser.parse_args()
    report = prove(args.evidence_root, args.output, args.candidate_bytes)
    print(json.dumps({key: report[key] for key in
        ("schema","status","candidate_bytes","maximum_invocation_bytes","required_stack_bytes",
         "maximum_owner_entry","complete_input_readback","runtime_qualified","default_runtime_adopted")}, sort_keys=True))
    raise SystemExit(0 if report["status"] == "STATIC_STACK_PASS" else 1)


if __name__ == "__main__":
    main()
