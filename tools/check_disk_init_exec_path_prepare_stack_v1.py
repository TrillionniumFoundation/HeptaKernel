#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read-only complete stack proof for the actual joined eighteen-object graph.

No previous stack result is imported. The new entry and all other exports are
analyzed separately against the complete actual linked text and ABI graph.
"""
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
SCHEMA = "heptakernel.disk-init-exec-path-prepare-stack-proof.v1"
ENTRY = "native_disk_init_exec_path_prepare_v1"
CAPTURE_ROLES = ("ownership","plan","transfer","root_stat")
PREPARE_ROLES = ("capture_adapter","prepare","joint","image","fd_plan","fd_close",
                 "metadata","layout","pages","fill","vectors","nonblock","return_frame")
ORDER = ("caller",*CAPTURE_ROLES,*PREPARE_ROLES)
CAPTURE_OBJECT_PINS = {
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
# Exact side-effect-free linker NOP bytes observed in the first complete
# eighteen-object image; do not infer padding from objdump text alone.
LINKER_PADDING_BYTES = frozenset(bytes.fromhex(raw) for raw in (
    "90","6690","0f1f00","0f1f4000","0f1f440000","660f1f440000",
    "660f1f840000000000","662e0f1f840000000000"))
BUILDER_PATH = "tools/build_disk_init_exec_path_prepare_static_v1.py"
BUILDER_PINS = (
    (19344,"82dc2fabc401a162016a7ad1dcec57cd6ab89fdd07b1ae8c5d324eeb112bf28d"),
    (20980,"c260313333b6caa5937e6ed8fe3da00006c7efd2ac9b275083d5d93be0900d77"))

STACK_NODES = (
 "ENTER_TAIL","CONDITIONAL","ORDINARY","READ_ONLY","SP_NAMES","BP_NAMES","R12_NAMES",
 "REG64","ProofError","require","Instruction","decode","direct_target",
 "push_pop_register","immediate","_frame_access","Analyzer")


PREPARE_PROVIDER = "native_disk_init_exec_capture_prepare_v1"
IMPORTS[PREPARE_PROVIDER] = ([1,6,7],1,14,1)
READER_PINS.update(json.loads(r'''{"tools/build_disk_init_exec_path_prepare_static_v1.py":[20980,"c260313333b6caa5937e6ed8fe3da00006c7efd2ac9b275083d5d93be0900d77"],"tools/author_disk_init_exec_path_prepare_v1.py":[14073,"4c1388391c60b1a4d3cb9c58a39541152cc607f74700905fc8702d0921874786"],"src/disk_init_exec_path_prepare_v1.hepta":[55770,"8738a7a5349a63da77fbe3a201d72048881eecafc6c61694d4c4b93f0565d718"],"compatibility/disk-init-exec-path-prepare-v1-abi.json":[9993,"004691d7c835a153f2c92811a11c7289d36bdbda01ad08922684ac0bc459d8d5"],"tests/disk_init_exec_capture_prepare_v1_build_support.py":[16769,"b0d23c3ee1b178808b02bb7b8cebe93123606a905f399a2fafdd5cd3155bc83d"],"tests/disk_init_exec_commit_prepare_compact_v1_build_support.py":[16174,"64945eb0ede79f3c4dc0adf8df2eb75b1bf1b6bb4a5901131f8c7befbe0c03f1"],"tests/disk_init_exec_commit_prepare_v1_build_support.py":[18033,"da865ed9ba6e092f30dcb90e3872b702381e6b667c22d8f067d3055623ff56c7"],"tests/disk_init_production_exec_plan_v1_build_support.py":[18801,"8eea59a113e1e216dc6657e7ff10a5b0416d3a3e5ade6412e40ceea92c51d586"],"tests/disk_init_exec_image_plan_build_support.py":[25225,"38f15a069445a08d6824363572c88fb8892cf18e86095a96a3a854dfde9b8c4a"]}'''))
PREPARE_RECORDS = json.loads(r'''{"fd_plan":[["native_disk_init_exec_fd_plan",2,[6,6,7],1,14,6,0,1],["native_disk_init_exec_fd_plan_validate",2,[6,6,6],1,10,6,0,1],["fd_exec_close",1,[6,7,7],3,14,6,1,1]],"fd_close":[["fd_exec_close",2,[6,7,7],3,14,6,0,1]],"metadata":[["native_disk_exec_load",2,[6,7,7],3,14,6,0,1]],"layout":[["native_disk_init_elf_layout",2,[6,6,7],3,14,6,0,1]],"pages":[["native_disk_exec_plan",2,[6,7,7],3,14,6,0,1],["native_disk_init_elf_pages",2,[7,7,7],3,14,6,0,1],["native_disk_exec_fill",1,[6,7,7],3,14,6,5,1]],"fill":[["native_disk_exec_fill",2,[6,7,7],3,14,6,0,1]],"image":[["native_disk_init_exec_image_plan",2,[6,7],1,14,4,0,1],["native_disk_init_exec_image_plan_validate",2,[6,6,7],1,14,6,0,1],["native_disk_init_exec_fd_plan",1,[6,6,7],1,14,6,1,1],["native_disk_exec_load",1,[6,7,7],3,14,6,1,1],["native_disk_init_elf_layout",1,[6,6,7],3,14,6,1,1],["native_disk_init_elf_pages",1,[7,7,7],3,14,6,1,1]],"joint":[["native_disk_init_production_exec_plan_v1",2,[6,7],1,14,4,0,1],["native_disk_init_production_exec_plan_v1_validate",2,[6,6,7],1,14,6,0,1],["native_disk_init_exec_image_plan",1,[6,7],1,14,4,1,1],["native_disk_init_production_exec_vectors_v1",1,[6,7],1,14,4,1,1]],"vectors":[["native_disk_init_production_exec_vectors_v1",2,[6,7],1,14,4,0,1]],"prepare":[["native_disk_init_exec_commit_prepare_compact_v1",2,[6,6,7],1,14,6,0,1],["native_disk_init_nonblock_begin",1,[7,7],1,14,4,1,1],["native_disk_init_production_exec_plan_v1",1,[6,7],1,14,4,1,1],["native_disk_init_production_exec_plan_v1_validate",1,[6,6,7],1,14,6,1,1],["vfs_exec_return_frame",1,[6,7,7],3,14,6,1,1],["native_disk_init_nonblock_end",1,[7,7,3],1,14,5,1,1]],"nonblock":[["native_disk_init_nonblock_begin",2,[7,7],1,14,4,0,1],["native_disk_init_nonblock_end",2,[7,7,3],1,14,5,0,1]],"return_frame":[["vfs_exec_return_frame",2,[6,7,7],3,14,6,0,1]],"caller":[["native_disk_init_exec_capture_prepare_v1",2,[1,6,7],1,14,5,0,1],["native_disk_init_exec_commit_prepare_compact_v1",1,[6,6,7],1,14,6,1,1]]}''')
PROVIDER_PINS = json.loads(r'''{"fd_plan":{"source_sha256":"8469921b5baddbdc105a92c79531c1a93c67472355e9f00b78cc1461181e4134","object_sha256":"d71157e5b693dc0dbab938519998ba0adf4b24c1b512f123ca73b8cf38035c59"},"fd_close":{"source_sha256":"7789f716b5e3292d775e355185546a358c98274d3f5fc69d91ed9bc7fde9ba8b","object_sha256":"2d00884ac4fb2527592400ba294e13db7a6a2f89486310a5a8bffef3353eb8d4"},"metadata":{"source_sha256":"2b17b72c120241525610c8101df5f3323cf96f2b2381d0cd9f3419a3286d3109","object_sha256":"f60b9da5ce77ed2ab1ad5166ac6bc28f60fe7e77b7653006ed90becf82424113"},"layout":{"source_sha256":"8b666a7ac0ae2d0421f2fd175fa4dfd5053a40b8b4145c3adc923ee65d5794a6","object_sha256":"029b291ed2df971abb56e1e045a98201b01c43902851008c21b29fccdfe843ee"},"pages":{"source_sha256":"1dedd05b6d9c6d1cf7521f8f307ff9453361073baad97902c7dcbae1eeec6ea0","object_sha256":"9938dde4987757951bcce5707d6337a0c7ea07183e3611d3e6ef8910f8eb347d"},"fill":{"source_sha256":"97499a1f3e5797552f4c839bc134e2131d41c6b58fd25367f2a7a7c76b939eb0","object_sha256":"e16743d1bd567efc069b530e07fbb07899afc49db1628ecd88907de606388a7a"}}''')
COMPILERS = json.loads(r'''{"core":"87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54","kernel":"b19fe9a9388a8f1fee38dda4549a7728ec88265d6cc51a571737afeb7e190a78","views":"58c29b2e61579f436b1231e89a1eb81b5cfa1fcf6036938f7fdb74e37781a3c4","disjoint":"f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07","user-views":"8451ca285c6eba5f79db672b3ed110d23ccec55d3ebf9807545d555f08397d5a"}''')
SOURCE_PINS = json.loads(r'''{"caller":"8738a7a5349a63da77fbe3a201d72048881eecafc6c61694d4c4b93f0565d718","ownership":"31e8e87d19032bbbf9af116315aa1d204f8be8cddd67b7715078d491cbd901cf","plan":"0e6cc54e9e1223075fbbc55e0fdf4f929d769a74949ec00b9e56fea1b8536cfe","transfer":"b7a6ca842e04585c817825f9974f907b97d2a6f3313b8f727056303adb16f1ff","root_stat":"713f3e3089bbb64365b2909c1d1a3263faed00908312144a2cc43f102357a5b4","capture_adapter":"684c63c39cd4b82345ba5a9c279d69ab539d73f7e003f07bf0ba3de3aead6264","prepare":"56babe6a8b4bcdfca2d851e2653639511dc1938aebd89abc836909fe19e46e30","joint":"196c8b80a79dba4456b5b0065a8ef32d0b82047754360112e7784c8d2296a4dd","image":"63f9fd67b2334ecf8a3916c9037d494e496791809c91e0331e5663fa020fb59b","vectors":"e77bdd1d835bd86c877bd5eabd0219bef63d2ac57a49a63ca03bb71b9f15e458","nonblock":"bda4e5cb5830e7e21c17599a4376cfd06a9bcdd274fc98c7857caf35551d96e6","return_frame":"d0c1084a0a2fd45aca927b343bc65cf1ababadfe954c180cfe4c290e8ad760ec"}''')
SOURCE_PINS.update({role:row["source_sha256"]for role,row in PROVIDER_PINS.items()})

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


def checked_builder(path):
    """Admit only the two complete, independently reviewed builder editions."""
    before = identity(path)
    pin = (before["bytes"],before["sha256"])
    require(pin in BUILDER_PINS,"Unreviewed complete static builder identity")
    raw,after = checked(path,pin)
    require(after==before,"Reviewed builder changed while reading")
    return raw,after


def json_bytes(value):
    return (json.dumps(value,indent=2,sort_keys=True,allow_nan=False)+"\n").encode()


def relative(value):
    p = PurePosixPath(value)
    require(isinstance(value,str) and value and str(p)==value and not p.is_absolute()
            and not any(x in (".","..") for x in p.parts), "Noncanonical member path")
    return Path(*p.parts)


def inventory(root):
    receipt = identity(root/"report.json")
    raw = (root/"report.json").read_bytes()
    require(identity(root/"report.json")==receipt,"Original report changed while reading")
    original = json.loads(raw)
    require(original["schema"]=="heptakernel.disk-init-exec-path-prepare-static-link.v1" and
            original["status"]=="STATIC_LINKED", "Original static build required")
    require(original["source_inputs"] and original["artifacts"] and
            original["complete_source_readback"] and original["complete_native_text_and_metadata_bound"],
            "Complete original inventory and binding required")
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
    require(set(original["objects"])==set(ORDER) and original["compiler_invocations"]==
            original["compiler_launch_requests"]==36 and not original["blocked_operations"] and
            original["graph"]["object_order"]==list(ORDER),"Original eighteen-object compilation differs")
    require(original["runtime_qualified"] is False and original["default_runtime_adopted"] is False,
            "Unexpected runtime qualification claim")
    for profile,digest in COMPILERS.items():
        require(original["toolchain_qualification"]["compilers"][profile]["sha256"]==digest,
                "Selected compiler identity differs")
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


def compile_inputs(root,original,objects):
    """Recheck all complete compile stdin, paired outputs and compiler profiles."""
    old = Path(original["output"])
    result = {}
    require(original["graph"]["object_paths"]==[original["objects"][r]["path"]for r in ORDER] and
            original["graph"]["object_sha256"]==[original["objects"][r]["object_sha256"]for r in ORDER],
            "Graph object/digest vector differs")
    for role,path in objects.items():
        row = original["objects"][role];raw = path.read_bytes()
        require(sha(raw)==row["object_sha256"],"Object differs: "+role)
        if role in CAPTURE_ROLES:
            require(sha(raw)==CAPTURE_OBJECT_PINS[role],"Released capture provider differs")
        if role in PROVIDER_PINS:
            require(sha(raw)==PROVIDER_PINS[role]["object_sha256"],"Original prepare provider differs")
        source = root/Path(row["source"]["path"]).relative_to(old) if "source" in row else path.with_suffix(".hepta")
        require(sha(source.read_bytes())==SOURCE_PINS[role],"Compile stdin differs: "+role)
        profile = ("user-views" if role=="caller" else "kernel" if role=="transfer" else
                   "views" if role in ("ownership","root_stat","metadata","layout","fill") else "disjoint")
        digest = row["compiler"]["sha256"]if "compiler" in row else row["compiler_sha256"]
        require(digest==COMPILERS[profile],"Compiler profile differs: "+role)
        prefix = ""if role in ("caller","transfer")else path.stem+"."
        expected = (path.parent/"native.o").read_bytes()if role=="transfer"else raw
        require(role!="transfer" or sha(expected)=="a6cc3e6325c344be060fcc5b2c738a0b466c6d93b69feb77c5be38b9f62cf3d7",
                "Original pre-rename terminal differs")
        streams=[]
        for index in range(2):
            out=path.parent/(prefix+"compile-"+str(index)+".stdout")
            err=path.parent/(prefix+"compile-"+str(index)+".stderr")
            require(out.read_bytes()==expected and err.read_bytes()==b"","Compiler streams differ: "+role)
            streams.append(dict(stdout=identity(out),stderr=identity(err)))
        result[role]=dict(object=identity(path),source=identity(source),profile=profile,
                          compiler_sha256=digest,paired_original_streams=streams)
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


def prove(root,output,candidate):
    root,output = root.absolute(),output.absolute()
    require(root==root.resolve(strict=True) and root.is_dir(),"Canonical evidence root required")
    require(output==output.resolve() and not output.exists() and not output.is_relative_to(root)
            and not output.is_relative_to(ROOT),"Fresh output outside evidence and checkout required")
    require(type(candidate) is int and 16<=candidate<=2**30 and candidate%16==0,
            "Candidate must be a 16-byte multiple at most 1 GiB")
    output.mkdir(parents=True)
    report = dict(schema=SCHEMA,status="FAIL",scope="actual joined eighteen-object private exec entry",
        candidate_only=True,candidate_bytes=candidate,compiler_invocations=0,
        generated_library_loads=0,subject_calls=0,physical_copy_executions=0,
        guest_executions=0,runtime_qualified=False,default_runtime_adopted=False,
        full_linux_acceptance="HOLD",previous_stack_result_imported=False)
    calls,blocked = [],[]
    saved_temp = tempfile.tempdir
    try:
        original,receipt,observed = inventory(root)
        report["original_report"] = receipt
        report["input_readback"] = dict(source_count=len(original["source_inputs"]),artifact_count=len(observed),artifacts=observed)
        sources = {}
        for namespace,base,pins in (("",ROOT,CHECKER_PINS),("original/",root/"inputs",READER_PINS)):
            for name,pin in pins.items():
                if namespace=="original/" and name==BUILDER_PATH:
                    raw,row = checked_builder(base/name)
                    report["selected_builder_identity"] = row
                    report["reviewed_builder_identities"] = [dict(bytes=n,sha256=h) for n,h in BUILDER_PINS]
                else:
                    raw,row = checked(base/name,pin)
                sources[namespace+name] = row
                target = output/"inputs"/(namespace+name)
                target.parent.mkdir(parents=True,exist_ok=True)
                target.write_bytes(raw)
        own = Path(__file__).resolve()
        sources["tools/check_disk_init_exec_path_prepare_stack_v1.py"] = identity(own)
        (output/"inputs/tools/check_disk_init_exec_path_prepare_stack_v1.py").write_bytes(own.read_bytes())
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
        report["complete_compile_inputs"] = compile_inputs(root,original,objects)
        linked = root/Path(original["graph"]["shared_library"]["path"]).relative_to(old)
        image = original["graph"]["shared_library"]
        require((identity(linked)["bytes"],identity(linked)["sha256"])==(image["bytes"],image["sha256"]),
                "Complete linked image differs")
        binding = linked_reader.linked_bindings(list(objects.values()),linked)
        require(binding==original["graph"]["linked_text_and_metadata"] and
                len(binding["objects"])==18 and sum(len(r["rel32"]) for r in binding["objects"])==23,
                "Complete original eighteen-object binding differs")
        caller = contract.inspect_object(objects["caller"].read_bytes(),imports=IMPORTS,exports=EXPORTS)
        require(caller==original["objects"]["caller"]["contract"],"Caller ABI differs")
        ordinary = nodes(root/"inputs/tests/disk_init_exec_capture_prepare_v1_build_support.py",
            ("inspect_object",),dict(ROLES=("caller",*PREPARE_ROLES[1:]),RECORDS=PREPARE_RECORDS,
                Path=Path,sha=sha,struct=struct,elf=scalar.elf,abi_records=abi_reader.abi_records),closure)
        for role in PREPARE_ROLES:
            ordinary.inspect_object(dict(original["objects"][role],path=str(objects[role])),
                                    "caller"if role=="capture_adapter"else role)
        binder = nodes(root/"inputs/tools/build_disk_init_exec_path_prepare_static_v1.py",
            ("bind_ordinary_abi",),dict(Path=Path,PREPARE_ROLES=PREPARE_ROLES,require=require,
                author=SimpleNamespace(PROVIDER=PREPARE_PROVIDER),
                capture=SimpleNamespace(production=SimpleNamespace(abi_records=abi_reader.abi_records),
                                        user_contract=contract)),closure)
        mapped={role:dict(original["objects"][role],path=str(path))for role,path in objects.items()}
        ordinary_binding=binder.bind_ordinary_abi(mapped)
        require(ordinary_binding==original["graph"]["ordinary_import_binding"],"Ordinary ABI links differ")
        expected_exports=set(ordinary_binding["complete_ordinary_export_names"])|{ENTRY,"native_disk_init_usercopy"}
        require(set(binding["closed_exports"])==expected_exports and len(expected_exports)==23,
                "Public export inventory differs")
        report.update(complete_linked_binding=binding,caller_abi=caller,
            ordinary_import_binding=ordinary_binding,complete_native_text_binding=True,
            complete_ordinary_abi_bound=True)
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
        require(entry["return_sites"]>0 and not analyzer.handoff_sites,"Joined entry return differs")
        entry_reachable=set(analyzer.decoded_reachable)
        entry_functions=set(analyzer.functions)
        entry_traps=set(analyzer.trap_sites)
        entry_calls=sum(len(analyzer.functions[key]["calls"])for key in entry_functions)
        public={}
        for name in sorted(expected_exports):
            bound=analyzer.function(symbols[name])
            public[name]=dict(entry_address=symbols[name],entry_bound_bytes=bound["bytes"],
                              with_external_call_return_bytes=bound["bytes"]+8)
        inside = {a for a in instructions if any(lo<=a<hi for lo,hi in spans)}
        require(analyzer.decoded_reachable<=inside,"Analyzed instruction is outside bound native text")
        padding = []
        for address,instruction in instructions.items():
            if address in inside:
                require(any(lo<=address and instruction.following<=hi for lo,hi in spans),
                        "Instruction crosses an object boundary")
            else:
                padding.append(check_linker_padding(instruction,spans))
        functions = []
        for (address,mode),row in sorted(analyzer.functions.items()):
            role = next(role for role,(lo,hi) in zip(ORDER,spans) if lo<=address<hi)
            functions.append(dict(row,name=names.get(address,"native@"+hex(address)),object_role=role,
                                  object_offset=address-spans[ORDER.index(role)][0],
                                  reachable_from_joined_entry=(address,mode) in entry_functions))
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
            reachable_functions=len(entry_functions),direct_call_sites=entry_calls,
            decoded_instructions=len(instructions),reachable_instructions=len(entry_reachable),
            complete_entry_reachable_instruction_coverage=True,
            complete_native_instruction_coverage=analyzer.decoded_reachable==inside,
            all_public_exports_analyzed=True,public_exports=public,
            all_export_reachable_functions=len(functions),
            all_export_reachable_instructions=len(analyzer.decoded_reachable),
            unreachable_native_instructions=sorted(inside-analyzer.decoded_reachable),
            other_export_bounds_added_to_entry=False,linked_text_bytes=len(text["data"]),
            linked_text_sha256=sha(text["data"]),linker_padding_instructions=len(instructions)-len(inside),
            linker_padding=padding,linker_padding_is_byte_bound=True,
            synchronous_trap_sites=sorted(analyzer.trap_sites),entry_synchronous_trap_sites=sorted(entry_traps),
            indirect_calls=0,recursive_calls=0,
            unknown_reachable_instructions=0,unknown_stack_mutations=0,inconsistent_stack_merges=0,
            analysis_ceiling_bytes=2**30,function_boundaries_inferred_from_prologues=False,
            bound_includes_workspace_bytes=False,
            preconditions=[
              "The actual joined eighteen-object entry executes synchronously with intact code and exclusive stack ownership.",
              "The external caller aligns RSP to 16 bytes before CALL; the entry return address occupies 8 bytes.",
              "The admitted HIA source, ABI, root extents, disjoint ownership and pointer contracts hold.",
              "No exception, IRQ, NMI, nested entry, or reentrant invocation consumes this stack."],
            limitations=[
              "This proves stack-pointer depth and local stack references, not arbitrary memory safety or compiler correctness.",
              "UD2 terminates the modeled synchronous path; exception handling and recovery remain unqualified.",
              "Caller-owned raw/context/workspace buffers are external roots, not local stack allocations in this graph.",
              "Kernel callback transport, live publication, asynchronous entry and SMP need separate proofs.",
              "Other public exports are analyzed separately; their bounds are not summed into the joined entry.",
              "Unreachable native instructions are reported explicitly; every object byte is bound and decoded.",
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
