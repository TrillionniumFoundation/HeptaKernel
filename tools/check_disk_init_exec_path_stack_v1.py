#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read-only complete stack proof for the published five-object pathname graph."""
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
    raise SystemExit("Static stack qualification requires assertions")
sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
SCHEMA = "heptakernel.disk-init-exec-path-stack-proof.v1"
ENTRY = "native_disk_init_exec_path_capture_v1"
ORDER = ("caller", "ownership", "plan", "transfer", "root_stat")
REPORT_PIN = (259589, "4808ce211518eea7b82363a874470c8844ab2623c36e0e3f9bec142ef28fc6b2")
IMAGE_SHA = "452a8a18c7a225a8f0f0e9b6a9ad2823874258e8382eb9cca49b9236ca0ce7c2"
OBJECT_PINS = {
 "caller": "6eaa7507a997dee2c58b52b54305d2460171bfb5c6f5dc1ea26ce477acf2a7c7",
 "ownership": "481c89ebaa45a113911250d4bb5ff00d420bae5f213803cb963b89183237a63b",
 "plan": "f71b7bbd487faae59d0c1b24b76a710ee7b0a4108daab377f6dd6de972b55a9e",
 "transfer": "27a516ee19e789752b2c3b2ed38c2befe218c3eeebb1a9e5c9ecc9a1ea3d9d92",
 "root_stat": "57e3957d351d027b01b0fb4a3c86dab3f501479f2074bdecc350daa7feb1c274"}
CHECKER_PINS = {
 "tools/check_disk_init_boot_stack.py":
  (33004, "5a91d2da50399ad05544a6dc4bb3982d6e9255ecf958be374f3b9f6fe840b0bb"),
 "compatibility/disk-init-boot-stack-abi.json":
  (2251, "a56f11dccf46619b02291ae567058284c8d0a8d7bd6e8bf86cc1b863d1134972")}
READER_PINS = {
 "tests/hia_link_scalar_support.py":
  (10416, "a2f723e13d85bb2bcde1e259cfce0cbbaa7e81c785eae24c1e6f73b0e6ee02c7"),
 "tests/disk_init_production_exec_capture_v1_build_support.py":
  (15236, "2f8c4b1aa77d0f20e5b16302376df32b36ace44a3015a678e1b57234c7dddf5f"),
 "tests/hia_link_views_support.py":
  (10537, "cc04bf8763a7c11aeaa4b9e7ef59e5c42d3ac9a066c28e1a0a2780afe2f7e455"),
 "tools/userviews_contract.py":
  (7284, "69c9daab5ca89cf33eb5b96bda886e0fcd922083c291de97413c834e3dd4084f")}
IMPORTS = {
 "native_disk_init_usercopy_plan": ([6,6,7],1,14,1),
 "native_disk_init_usercopy": ([6,6,7],1,30,1),
 "native_vfs_path_stat_root": ([6,7,6],1,14,1)}
EXPORTS = {ENTRY: ([6,6,7],1,30,0)}
STACK_NODES = (
 "ENTER_TAIL","CONDITIONAL","ORDINARY","READ_ONLY","SP_NAMES","BP_NAMES","R12_NAMES",
 "REG64","ProofError","require","Instruction","decode","direct_target",
 "push_pop_register","immediate","_frame_access","Analyzer")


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


def inventory(root):
    raw,receipt = checked(root/"report.json",REPORT_PIN)
    original = json.loads(raw)
    require(original["schema"]=="heptakernel.disk-init-exec-path-static-link.v1" and
            original["status"]=="STATIC_LINKED", "Original static build required")
    require(len(original["source_inputs"])==265 and len(original["artifacts"])==323,
            "Original inventory changed")
    old = Path(original["output"])
    require(old.is_absolute(), "Original output must be absolute")
    observed = {}
    for name,row in original["artifacts"].items():
        p = relative(name)
        require(Path(row["path"])==old/p, "Artifact is outside original root")
        _,observed[name] = checked(root/p,(row["bytes"],row["sha256"]))
    found = set()
    for p in root.rglob("*"):
        require(not p.is_symlink(), "Evidence symlink refused")
        if p.is_file():
            found.add(str(p.relative_to(root)))
        else:
            require(p.is_dir(), "Evidence special file refused")
    require(found==set(observed)|{"report.json"}, "Extra or missing evidence files")
    for name,row in original["source_inputs"].items():
        relative(name)
        seen = observed["inputs/"+name]
        require((seen["bytes"],seen["sha256"])==(row["bytes"],row["sha256"]),
                "Frozen source input differs")
    require(set(original["objects"])==set(ORDER) and original["compiler_invocations"]==10
            and not original["blocked_operations"], "Original five-object compilation differs")
    for key in ("subject_calls","generated_library_loads","guest_executions",
                "physical_copy_executions","native_admission_gate_executions"):
        require(original[key]==0,"Original scope differs: "+key)
    return original,receipt,observed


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


def prove(root,output,candidate):
    root,output = root.absolute(),output.absolute()
    require(root==root.resolve(strict=True) and root.is_dir(),"Canonical evidence root required")
    require(output==output.resolve() and not output.exists() and not output.is_relative_to(root)
            and not output.is_relative_to(ROOT),"Fresh output outside evidence and checkout required")
    require(type(candidate) is int and 16<=candidate<=2**30 and candidate%16==0,
            "Candidate must be a 16-byte multiple at most 1 GiB")
    output.mkdir(parents=True)
    report = dict(schema=SCHEMA,status="FAIL",scope="unchanged five-object pathname capture graph",
        candidate_only=True,candidate_bytes=candidate,compiler_invocations=0,
        generated_library_loads=0,subject_calls=0,physical_copy_executions=0,
        guest_executions=0,runtime_qualified=False,default_runtime_adopted=False,
        full_linux_acceptance="HOLD")
    calls,blocked = [],[]
    saved_temp = tempfile.tempdir
    try:
        original,receipt,observed = inventory(root)
        report["original_report"] = receipt
        report["input_readback"] = dict(source_count=265,artifact_count=323,artifacts=observed)
        sources = {}
        for namespace,base,pins in (("",ROOT,CHECKER_PINS),("original/",root/"inputs",READER_PINS)):
            for name,pin in pins.items():
                raw,row = checked(base/name,pin)
                sources[namespace+name] = row
                target = output/"inputs"/(namespace+name)
                target.parent.mkdir(parents=True,exist_ok=True)
                target.write_bytes(raw)
        own = Path(__file__).resolve()
        sources["tools/check_disk_init_exec_path_stack_v1.py"] = identity(own)
        (output/"inputs/tools/check_disk_init_exec_path_stack_v1.py").write_bytes(own.read_bytes())
        report["checker_sources"] = sources
        policy = json.loads((ROOT/"compatibility/disk-init-boot-stack-abi.json").read_bytes())
        require((policy["minimum_capacity_multiple"],policy["additional_reserve_bytes"])==(3,4096),
                "Existing margin arithmetic changed")
        report["margin_policy"] = dict(minimum_capacity_multiple=3,additional_reserve_bytes=4096,
            reference=sources["compatibility/disk-init-boot-stack-abi.json"],
            boot_entry_preconditions_not_inherited=True)
        decoder = Path(shutil.which("objdump") or "").resolve(strict=True)
        report["decoder"] = identity(decoder)
        report["interpreter"] = identity(Path(sys.executable).resolve(strict=True))
        scratch = output/"decode-scratch"
        scratch.mkdir()
        tempfile.tempdir = str(scratch)
        calls,blocked = decoder_guard(decoder,scratch)
        def retained_run(*args,**kwargs):
            try:
                completed = subprocess.run(*args,**kwargs)
            except subprocess.CalledProcessError as error:
                for name in ("stdout","stderr"):
                    (output/("objdump."+name+".txt")).write_text(getattr(error,name) or "",encoding="utf-8")
                raise
            for name in ("stdout","stderr"):
                value = getattr(completed,name)
                require(isinstance(value,str),"Original text-mode result required")
                (output/("objdump."+name+".txt")).write_text(value,encoding="utf-8")
            report["decoder_exit_code"] = completed.returncode
            return completed
        closure = []
        stack = nodes(ROOT/"tools/check_disk_init_boot_stack.py",STACK_NODES,
            dict(dataclass=dataclass,re=re,struct=struct,subprocess=SimpleNamespace(run=retained_run),
                 tempfile=tempfile,Path=Path),closure)
        scalar = nodes(root/"inputs/tests/hia_link_scalar_support.py",("elf",),dict(struct=struct),closure)
        linked_reader = nodes(root/"inputs/tests/disk_init_production_exec_capture_v1_build_support.py",
            ("linked_bindings",),dict(Path=Path,struct=struct,sha=sha,
                retained=SimpleNamespace(object_elf=scalar.elf)),closure)
        abi_reader = nodes(root/"inputs/tests/hia_link_views_support.py",("abi_records",),
            dict(Path=Path,struct=struct,elf=scalar.elf),closure)
        contract = nodes(root/"inputs/tools/userviews_contract.py",
            ("SECTION","MAGIC","CONTRACT","TERMINALS","inspect_object","bind_ordinary_providers"),
            dict(struct=struct,elf=scalar.elf,sha=sha),closure)
        report["original_function_closures"] = closure
        old = Path(original["output"])
        objects = {role:root/Path(original["objects"][role]["path"]).relative_to(old) for role in ORDER}
        for role,p in objects.items():
            require(identity(p)["sha256"]==OBJECT_PINS[role],"Released object differs: "+role)
        linked = root/"linked/exec-path-real.so"
        require(identity(linked)["sha256"]==IMAGE_SHA,"Complete linked image differs")
        binding = linked_reader.linked_bindings(list(objects.values()),linked)
        require(binding==original["graph"]["linked_text_and_metadata"] and
                sum(len(r["rel32"]) for r in binding["objects"])==4,"Complete original binding differs")
        caller = contract.inspect_object(objects["caller"].read_bytes(),imports=IMPORTS,exports=EXPORTS)
        require(caller==original["objects"]["caller"]["contract"],"Caller ABI differs")
        ordinary = [row for role in ("ownership","plan","root_stat") for row in abi_reader.abi_records(objects[role])]
        require(contract.bind_ordinary_providers(caller,ordinary)==original["graph"]["ordinary_import_binding"],
                "Ordinary provider ABI differs")
        report.update(complete_linked_binding=binding,caller_abi=caller,ordinary_provider_records=ordinary)
        parsed = scalar.elf(linked.read_bytes())
        text = parsed["sections"][".text"]
        (output/"linked-text.bin").write_bytes(text["data"])
        spans = [(r["base"],r["base"]+r["bytes"]) for r in binding["objects"]]
        require(all(a[1]<=b[0] for a,b in zip(spans,spans[1:])),"Object spans overlap")
        symbols = {n:r["value"] for n,r in parsed["symbols"].items()}
        names = {symbols[n]:n for n in binding["closed_exports"]}
        instructions = stack.decode(text["data"],text["address"],decoder)
        # The analysis ceiling is separate from the proposed capacity, so a
        # deficient candidate still records the complete derived bound.
        analyzer = stack.Analyzer(instructions,spans,symbols,None,2**30)
        entry = analyzer.function(symbols[ENTRY])
        require(not analyzer.handoff_sites,"Unexpected stack handoff")
        inside = {a for a in instructions if any(lo<=a<hi for lo,hi in spans)}
        require(analyzer.decoded_reachable==inside,"Native instructions remain outside the entry proof")
        for address,instruction in instructions.items():
            if address in inside:
                require(any(lo<=address and instruction.following<=hi for lo,hi in spans),
                        "Instruction crosses an object boundary")
            else:
                require(instruction.operation=="nop" or instruction.operation=="cs" and
                        instruction.operands.startswith("nop "),"Non-padding instruction outside objects")
        functions = []
        for (address,mode),row in sorted(analyzer.functions.items()):
            role = next(role for role,(lo,hi) in zip(ORDER,spans) if lo<=address<hi)
            functions.append(dict(row,name=names.get(address,"native@"+hex(address)),object_role=role,
                                  object_offset=address-spans[ORDER.index(role)][0]))
        longest = []
        for index,address in enumerate(entry["chain"]):
            row = next(r for r in functions if r["start"]==address)
            target = entry["chain"][index+1] if index+1<len(entry["chain"]) else None
            edges = [c for c in row["calls"] if c["target"]==target and c["bound"]==row["bytes"]]
            require(target is None or edges,"Longest path edge is not bound")
            longest.append(dict(address=address,name=row["name"],object_role=row["object_role"],
                object_offset=row["object_offset"],transitive_bytes=row["bytes"],matching_calls=edges,
                contribution_bytes=edges[0]["caller_debt"]+8 if edges else row["bytes"],
                call_return_bytes=8 if edges else 0))
        require(sum(r["contribution_bytes"] for r in longest)==entry["bytes"],"Longest path sum differs")
        maximum = entry["bytes"]+8
        required = maximum*3+4096
        report.update(entry_address=symbols[ENTRY],entry_bound_bytes=entry["bytes"],
            external_entry_return_bytes=8,maximum_invocation_bytes=maximum,required_stack_bytes=required,
            candidate_fits_raw_bound=maximum<=candidate,candidate_meets_margin=required<=candidate,
            candidate_margin_deficit_bytes=max(0,required-candidate),
            all_internal_return_addresses_included=True,longest_path=longest,functions=functions,
            reachable_functions=len(functions),direct_call_sites=sum(len(r["calls"]) for r in functions),
            decoded_instructions=len(instructions),reachable_instructions=len(inside),
            complete_native_instruction_coverage=True,linked_text_bytes=len(text["data"]),
            linked_text_sha256=sha(text["data"]),linker_padding_instructions=len(instructions)-len(inside),
            synchronous_trap_sites=sorted(analyzer.trap_sites),indirect_calls=0,recursive_calls=0,
            unknown_instructions=0,unknown_stack_mutations=0,inconsistent_stack_merges=0,
            analysis_ceiling_bytes=2**30,function_boundaries_inferred_from_prologues=False,
            bound_includes_workspace_bytes=False,
            preconditions=[
              "Intact released five-object code executes synchronously with exclusive stack ownership.",
              "The external caller aligns RSP to 16 bytes before CALL; the entry return address occupies 8 bytes.",
              "The admitted HIA source, ABI, root extents, disjoint ownership and pointer contracts hold.",
              "No exception, IRQ, NMI, nested entry, or reentrant invocation consumes this stack."],
            limitations=[
              "This proves stack-pointer depth and local stack references, not arbitrary memory safety or compiler correctness.",
              "UD2 terminates the modeled synchronous path; exception handling and recovery remain unqualified.",
              "Caller-owned raw/context/workspace buffers are external roots, not local stack allocations in this graph.",
              "The prepare owner, callback transport and full kernel stack need separate combined-graph analysis.",
              "Candidate arithmetic changes no configured kernel stack extent or default runtime."])
        before = dict(observed,**{"report.json":receipt})
        require(all(identity(root/name)==row for name,row in before.items()),"Original evidence changed")
        require(all(identity(row["path"])==row for row in sources.values()),"Checker source changed")
        require(identity(decoder)==report["decoder"] and identity(report["interpreter"]["path"])==
                report["interpreter"],"Analysis tool changed")
        require(len(calls)==1 and not blocked,"Unexpected execution request")
        report.update(status="STATIC_STACK_PASS" if required<=candidate else "MARGIN_INSUFFICIENT",
            complete_input_readback=True,original_static_build_unmodified=True)
    except BaseException as error:
        report["error"] = repr(error)
        raise
    finally:
        tempfile.tempdir = saved_temp
        report["decoder_invocations"],report["blocked_operations"] = calls,blocked
        report["artifacts"] = {str(p.relative_to(output)):identity(p) for p in sorted(output.rglob("*")) if p.is_file()}
        (output/"report.json").write_bytes(json_bytes(report))
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence-root",type=Path,required=True)
    parser.add_argument("--output",type=Path,required=True)
    parser.add_argument("--candidate-bytes",type=int,default=65536)
    args = parser.parse_args()
    report = prove(args.evidence_root,args.output,args.candidate_bytes)
    print(json.dumps({k:report[k] for k in ("status","entry_bound_bytes","external_entry_return_bytes",
        "maximum_invocation_bytes","required_stack_bytes","candidate_bytes","reachable_functions",
        "reachable_instructions","direct_call_sites","subject_calls","runtime_qualified")},sort_keys=True))
    return 0 if report["status"]=="STATIC_STACK_PASS" else 1


if __name__=="__main__":
    raise SystemExit(main())
