#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify bounded scaled-decimal HIA against unchanged Linux C with complete owned-buffer observations."""
from __future__ import annotations
import argparse, ast
from collections import Counter
import ctypes as C
import gzip, hashlib, json
from pathlib import Path
import shutil, struct, subprocess, sys
if sys.flags.optimize or not __debug__:raise SystemExit("Assertions are required")
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tests"),str(ROOT/"tools")]
import author_linux_kstrtodec64_v1 as author
import linux_kstrtodec64_v1_cases as catalog
import hia_primitives_native as native
SCHEMA="heptakernel.linux-kstrtodec64-native.v1"
LOCK=ROOT/"compatibility/native-linux-kstrtodec64-v1-linux-source-lock.json"
HOST_LOCK=ROOT/"compatibility/native-linux-kstrtodec64-v1-host-reference-lock.json"
REF=ROOT/"tests/linux_reference/kstrtodec64_v1_locked"
SHIM=ROOT/"tests/linux_reference/kstrtodec64_v1_shim"
WRAPPER=ROOT/"tests/linux_reference/kstrtodec64_v1.c"
VECTORS=ROOT/"tests/fixtures/linux_kstrtodec64_v1/original-decimal-test-vectors.json"
HOST_DOC=ROOT/"docs/native-linux-kstrtodec64-v1-host-reference.md"
LINUX_COMMIT="7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
HOST_LOCK_SHA256="c60e3e54db61c385ca19322d36e3e3e96c9b83ca868fe8d8c145a1d26d1591f7"
UNSIGNED="native_linux_kstrtoudec64_v1"
SIGNED="native_linux_kstrtodec64_v1"
EXPORTS=(UNSIGNED,SIGNED)
ORACLE_MAP={UNSIGNED:"reference_linux_kstrtoudec64_v1",SIGNED:"reference_linux_kstrtodec64_v1"}
GETTER_EXPORT="reference_linux_kstrtodec64_observations_v1"
ORACLE_NAMES=tuple(ORACLE_MAP.values())+(GETTER_EXPORT,)
VARIANTS=("drop-fraction","retain-scale-high32","reject-int64-min")
REFERENCE_ENV={"PATH":"/usr/bin:/bin","LC_ALL":"C"}
DEPENDENCY_TARGET="heptakernel-kstrtodec64-reference"
QUALIFICATION_INPUTS=[
    "compatibility/hia-irq-user-toolchain-lock.json",
    "compatibility/hia-kernel-rf-toolchain-lock.json",
    "compatibility/hia-kernel-toolchain-lock.json",
    "compatibility/hia-kernel-views-toolchain-lock.json",
    "compatibility/hia-link-disjoint-toolchain-lock.json",
    "compatibility/hia-link-scalar-toolchain-lock.json",
    "compatibility/hia-link-subviews-toolchain-lock.json",
    "compatibility/hia-link-views-toolchain-lock.json",
    "compatibility/hia-pf-user-toolchain-lock.json",
    "compatibility/hia-syscall-capture-toolchain-lock.json",
    "compatibility/hia-toolchain-lock.json",
    "compatibility/hia-user-frame-toolchain-lock.json",
    "compatibility/hia-user-views-toolchain-lock.json",
    "compatibility/hia-usercopy-toolchain-lock.json",
    "compatibility/hia-vm-views-toolchain-lock.json",
    "compatibility/qemu-pf-rsvd-toolchain-lock.json",
    "src/hia_view_prelink.hepta",
    "tools/author_hia_scalar_prelink.py",
    "tools/author_hia_view_prelink.py",
    "tools/bootstrap_hia_kernel.py",
    "tools/bootstrap_hia_link_disjoint.py",
    "tools/bootstrap_hia_link_subviews.py",
    "tools/bootstrap_hia_link_views.py",
    "tools/hia_link_disjoint_overlay.py",
    "tools/hia_link_scalar_overlay.py",
    "tools/hia_link_subviews_overlay.py",
    "tools/hia_link_views_overlay.py"
]
MASK64=(1<<64)-1
MASK32=(1<<32)-1
GUARD_BYTES=32
HELPER_MODULES=[
 "tests/hia_primitives_native.py","tests/hia_link_scalar_support.py","tests/hia_link_views_support.py",
 "tests/test_hia_link_scalar.py","tests/vfs_exec_io_syscall_support.py",
 "tests/vfs_exec_pio_syscall_support.py","tests/vfs_io_syscall_support.py",
 "tests/vfs_lifecycle_syscall_support.py","tests/vfs_scalar_syscall_support.py",
 "tests/virtio_blk_legacy_support.py","tools/bootstrap_hia_kernel.py",
 "tools/bootstrap_hia_link_disjoint.py","tools/bootstrap_hia_link_scalar.py",
 "tools/bootstrap_hia_link_views.py","tools/build_hia_vfs_linked_io.py",
 "tools/check_stack_unsigned_core_arithmetic.py","tools/hia_object_snapshot.py",
 "tools/hia_ordinary_elf.py","tools/hia_view_prelink24.py"]
SCOPE=dict(logical_parameters=[6,1,7],physical_argument_words=5,
 independent_allocations_per_triplet=4,guard_minimum_bytes_per_side=GUARD_BYTES,
 allocation_extra_alignment_bytes=7,requested_alignments=list(range(8)),
 complete_readonly_input_and_output_observed=True,readonly_page_protection=False,
 guarded_live_disjoint_roots=True,intermediate_memory_writes_observed=False,
 protected_calls=0,guest_calls=0,default_runtime_adopted=False,
 physical_memory_operations=False,original_C_userspace_only=True,
 original_C_aligned_local_initialized_from_complete_output=True,
 original_C_local_unconditionally_written_back=True,original_C_out_value_observed_on_error=True,
 wrapper_entry_counter_observed=True,warning_upper_word_observed=True,
 warning_request_counter_present=False,serial_wrapper_getter_pairing=True,
 counter_thread_safety_claimed=False,kernel_warning_output_integrated=False,
 original_entry_admission="output len8, capture len1..4096, and a NUL; independent of parse status",
 raw_scale_projection_bits=32,actual_C_dependency_files=31,
 original_kernel_tests_executed=False,extracted_original_decimal_rows=108,
 full_linux_acceptance="HOLD")

def encoded(value):
    return json.dumps(value,sort_keys=True,separators=(",",":"),allow_nan=False)

def same(actual,expected,message):
    native.require(encoded(actual)==encoded(expected),message)

def strict(raw):
    def pairs(items):
        result={}
        for key,value in items:
            if key in result:raise ValueError("Duplicate JSON key")
            result[key]=value
        return result
    def invalid(value):raise ValueError("Nonfinite JSON")
    return json.loads(raw,object_pairs_hook=pairs,parse_constant=invalid)

def identity(path):return native.identity(Path(path))

def saved(path,value):
    path=Path(path)
    with path.open("x",encoding="utf-8") as stream:stream.write(json.dumps(value,indent=2,sort_keys=True)+"\n")

def contract():
    same(author.SOURCE.read_bytes().hex(),author.generate().hex(),"Source differs from deterministic author")
    abi=strict(author.ABI.read_bytes())
    same(abi,author.contract(author.generate()),"ABI differs")
    return abi

def literal_checks():
    return catalog.literal_checks()

def properties():
    return catalog.independent_properties()

def exact_u64(value,message):
    native.require(type(value) is int and 0<=value<=MASK64,message)
    return value

def inputs():
    paths={Path(__file__).resolve(),Path(author.__file__).resolve(),Path(catalog.__file__).resolve(),
           author.SOURCE,author.ABI,author.PARENT,LOCK,HOST_LOCK,WRAPPER,VECTORS,HOST_DOC,
           ROOT/"docs/native-linux-kstrtodec64-v1.md",
           ROOT/"tests/replay_linux_kstrtodec64_v1.py",ROOT/"tools/linux_kstrtodec64_v1.mk",
           ROOT/"compatibility/disk-init-boot-stack-abi.json",
           ROOT/"compatibility/hia-view-prelink24-lock.json",
           ROOT/"src/hia_view_prelink.hepta",ROOT/"src/hia_view_prelink24.hepta"}
    paths.update(ROOT/name for name in QUALIFICATION_INPUTS+HELPER_MODULES)
    paths.update(p for p in REF.rglob("*") if p.is_file())
    paths.update(p for p in SHIM.rglob("*") if p.is_file())
    paths.update((ROOT/"compatibility").glob("hia*-lock.json"))
    for path in paths:native.require(path.is_file(),"Required source input missing: "+str(path))
    pending=[p for p in paths if p.suffix==".py"];visited=set()
    while pending:
        path=pending.pop()
        if path in visited:continue
        visited.add(path);tree=ast.parse(path.read_text());names=[]
        for node in ast.walk(tree):
            if isinstance(node,ast.Import):names.extend(a.name.split(".")[0] for a in node.names)
            if isinstance(node,ast.ImportFrom) and node.module:names.append(node.module.split(".")[0])
        for name in names:
            for folder in (ROOT/"tests",ROOT/"tools"):
                candidate=folder/(name+".py")
                if candidate.is_file() and candidate not in visited:
                    paths.add(candidate);pending.append(candidate)
    return {str(p.resolve().relative_to(ROOT)):identity(p) for p in sorted(paths)}

def abi_exports():
    return {name:dict(parameters=[6,1,7],effects=14) for name in EXPORTS}

def exact_hex(value,message):
    native.require(type(value) is str,message)
    try:raw=bytes.fromhex(value)
    except ValueError as error:raise ValueError(message) from error
    same(raw.hex(),value,message)
    return raw

def public_case(case,control=False):
    fields={"id","family","export","captured_hex","raw_scale","initial_output_hex"}
    extras={"variant","wrong_return_code","wrong_output_hex"} if control else set()
    native.require(type(case) is dict and set(case)==fields|extras,"Unexpected decimal case fields")
    captured,scale,initial=catalog.unpack_case(case)
    if control:
        native.require(case["variant"] in VARIANTS,"Wrong incorrect implementation label")
        native.require(len(bytes.fromhex(case["wrong_output_hex"]))==len(initial),
                       "Incorrect witness output root length differs")
    return {**{name:case[name] for name in fields}, "oracle_entry":ORACLE_MAP[case["export"]],
            "classification":catalog.classification(case)}

def model(case):
    public_case(case,"variant" in case)
    result=catalog.expected(case)
    native.require(type(result) is dict and set(result)=={"return_code","output_hex","original_entries"},
                   "Unexpected independent model result")
    exact_u64(result["return_code"],"Exact model return required")
    out=exact_hex(result["output_hex"],"Exact complete model output required")
    captured,_,initial=catalog.unpack_case(case)
    same(len(out),len(initial),"Model output root length differs")
    native.require(type(result["original_entries"]) is int and result["original_entries"] in (0,1),
                   "Exact original entry prediction required")
    same(result["original_entries"],int(len(initial)==8 and 1<=len(captured)<=4096 and b"\0" in captured),
         "Original entry admission must be independent of parse status")
    if result["return_code"]!=0:same(out.hex(),initial.hex(),"Model error changes output")
    return result

def linux_observation(observation,word):
    exact_u64(word,"Exact original observation word required")
    return dict(**observation,observations=word,original_entries=word&MASK32,
                warning_requests=word>>32)

def guard_pattern(role,side,length):
    native.require(role in ("hia-input","hia-output","linux-input","linux-output") and
                   side in ("left","right") and GUARD_BYTES<=length<=GUARD_BYTES+7,
                   "Invalid guard description")
    seed=hashlib.sha256(("kstrtodec64-v1/"+role+"/"+side).encode("ascii")).digest()
    return (seed*2)[:length]

def alignment_pair(index):
    native.require(type(index) is int and index>=0,"Invalid call index")
    return index%8,(index//8)%8

def snapshot_value(address,initial,role,alignment,complete):
    exact_u64(address,"Exact allocation address required")
    native.require(address>0 and type(alignment) is int and 0<=alignment<8,"Invalid memory address/alignment")
    total=2*GUARD_BYTES+7+len(initial)
    native.require(address+total<=1<<64,"Allocation span exceeds address carrier")
    offset=GUARD_BYTES+(alignment-(address+GUARD_BYTES))%8
    native.require(type(complete) is bytes and len(complete)==len(initial),"Complete root bytes required")
    raw=guard_pattern(role,"left",offset)+complete+guard_pattern(role,"right",total-offset-len(initial))
    return dict(role=role,address=address,allocation_bytes=total,root_offset=offset,
                root_address=address+offset,root_bytes=len(initial),alignment=alignment,bytes_hex=raw.hex())

class OwnedBuffer:
    def __init__(self,initial,role,alignment):
        native.require(type(initial) is bytes,"Owned byte root required")
        self.storage=(C.c_ubyte*(2*GUARD_BYTES+7+len(initial)))()
        self.initial=initial;self.role=role;self.alignment=alignment
        self.address=C.addressof(self.storage)
        self.description=snapshot_value(self.address,initial,role,alignment,initial)
        C.memmove(self.address,bytes.fromhex(self.description["bytes_hex"]),
                  self.description["allocation_bytes"])
        self.pointer=self.description["root_address"]
    def snapshot(self):
        raw=C.string_at(self.address,self.description["allocation_bytes"])
        return dict(self.description,bytes_hex=raw.hex())

def buffer_pair(case,index,side):
    captured,_,initial=catalog.unpack_case(case)
    input_alignment,output_alignment=alignment_pair(index)
    return dict(input=OwnedBuffer(captured,side+"-input",input_alignment),
                output=OwnedBuffer(initial,side+"-output",output_alignment))

def pair_snapshot(pair):
    return {name:pair[name].snapshot() for name in ("input","output")}

def root_hex(snapshot):
    raw=exact_hex(snapshot["bytes_hex"],"Complete observed allocation hex required")
    begin=snapshot["root_offset"];size=snapshot["root_bytes"]
    native.require(type(begin) is int and type(size) is int and 0<=begin<=len(raw) and
                   0<=size<=len(raw)-begin,"Observed root outside allocation")
    return raw[begin:begin+size].hex()

def physical_arguments(case,snapshot):
    captured,scale,initial=catalog.unpack_case(case)
    result=[snapshot["input"]["root_address"],len(captured),scale,
            snapshot["output"]["root_address"],len(initial)]
    for value in result:exact_u64(value,"Exact physical argument required")
    return result

def verify_memory(memory,case,index,side,output_hex):
    native.require(type(memory) is dict and set(memory)=={"before","after"},"Unexpected memory observation")
    captured,_,initial=catalog.unpack_case(case)
    final=exact_hex(output_hex,"Complete expected output required")
    input_alignment,output_alignment=alignment_pair(index)
    before=memory["before"]
    native.require(type(before) is dict and set(before)=={"input","output"},"Missing complete roots")
    wanted_before={
        "input":snapshot_value(before["input"]["address"],captured,side+"-input",input_alignment,captured),
        "output":snapshot_value(before["output"]["address"],initial,side+"-output",output_alignment,initial)}
    wanted_after={
        "input":wanted_before["input"],
        "output":snapshot_value(before["output"]["address"],initial,side+"-output",output_alignment,final)}
    same(memory,dict(before=wanted_before,after=wanted_after),
         "Complete input/output allocation, alignment, guard, root or readonly bytes differ")
    return physical_arguments(case,wanted_before)

def verify_disjoint(hia,linux):
    spans=[]
    for observation in (hia,linux):
        for item in observation["buffers"]["before"].values():
            start=item["address"];end=start+item["allocation_bytes"]
            spans.append((start,end))
    native.require(len(spans)==4,"Four independent allocations required")
    spans.sort()
    native.require(all(left[1]<=right[0] for left,right in zip(spans,spans[1:])),
                   "Captured/output allocations overlap")

def verify_target(observation,case,index,side,result,output_hex):
    native.require(type(observation) is dict and set(observation)=={"result","output_hex","buffers"},
                   "Unexpected target observation")
    exact_u64(observation["result"],"Exact target return required")
    same(observation["result"],result,"Target return differs")
    same(observation["output_hex"],output_hex,"Target complete output differs")
    return verify_memory(observation["buffers"],case,index,side,output_hex)

def verify_observation(row,index,case):
    expected=model(case);public=public_case(case)
    native.require(type(row) is dict and set(row)==set(public)|{"index","model","hia","linux"},
                   "Unexpected observation fields")
    same({k:row[k] for k in set(public)|{"index","model"}},
         dict(index=index,**public,model=expected),"Raw case, model or ordering differs")
    verify_target(row["hia"],case,index,"hia",expected["return_code"],expected["output_hex"])
    linux=row["linux"]
    native.require(type(linux) is dict and set(linux)==
                   {"result","output_hex","buffers","observations","original_entries","warning_requests"},
                   "Unexpected original C observation")
    base={k:linux[k] for k in ("result","output_hex","buffers")}
    verify_target(base,case,index,"linux",expected["return_code"],expected["output_hex"])
    same(linux,linux_observation(base,expected["original_entries"]),
         "Original entry or fixed-zero upper word differs from admission")
    verify_disjoint(row["hia"],linux)
    return expected

def reference_files():
    lock=strict(LOCK.read_bytes());host=strict(HOST_LOCK.read_bytes())
    same(lock,author.source_lock(),"Original source lock differs from deterministic author")
    same(native.sha(HOST_LOCK.read_bytes()),HOST_LOCK_SHA256,"Frozen revision-2 host lock differs")
    for value in (lock,host):
        same(value["commit"],LINUX_COMMIT,"Wrong Linux commit")
        same(value["repository"],"gregkh/linux","Wrong Linux repository")
    names=sorted(["lib/kstrtox.c","lib/kstrtox.h","include/linux/kstrtox.h","lib/test-kstrtox.c",
           "lib/ctype.c","include/linux/ctype.h","include/linux/args.h","lib/math/int_pow.c",
           "include/linux/overflow.h","include/linux/errno.h",
           "include/uapi/asm-generic/errno-base.h","include/linux/math.h","include/linux/types.h"])
    same([row["upstream_path"] for row in lock["files"]],names,"Wrong complete original set/order")
    originals={}
    for row in lock["files"]:
        name=row["upstream_path"];path=ROOT/row["local_path"]
        native.require(type(name) is str and not Path(name).is_absolute() and
                       all(part not in ("",".","..") for part in name.split("/")),"Invalid fixed Linux path")
        native.require(path.resolve()==(REF/name).resolve(),"Wrong original Linux location")
        native.require(name not in originals,"Duplicate original source")
        raw=path.read_bytes()
        same(len(raw),row["bytes"],"Original size changed")
        same(native.sha(raw),row["sha256"],"Original SHA changed")
        same(hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest(),row["git_blob"],
             "Original Git identity changed")
        originals[name]=raw
    same(native.sha(originals["lib/kstrtox.c"]),catalog.SOURCE_SHA256,"Catalog original differs")
    same(native.sha(originals["lib/test-kstrtox.c"]),catalog.TEST_SHA256,"Original test data differs")
    same(host["source_lock"],dict(local_path=str(LOCK.relative_to(ROOT)),bytes=LOCK.stat().st_size,
                                 sha256=native.sha(LOCK.read_bytes())),"Host/source lock binding differs")
    same(host["reference_revision"],2,"Original output parameter must be observed on errors")
    same(host["original_source_modifications"],[],"Original Linux text must remain unchanged")
    sources=["lib/ctype.c","lib/math/int_pow.c","lib/kstrtox.c"]
    headers=sorted(name for name in names if name.endswith(".h"))
    same(host["compiled_originals"],sources,"Wrong original translation-unit includes")
    same(host["compiled_original_headers"],headers,"Wrong original headers")
    by_name={row["upstream_path"]:row for row in lock["files"]}
    same(host["included_originals"],[by_name[name] for name in sources],"Included original C differs")
    same(host["included_original_headers"],[by_name[name] for name in headers],"Included original header differs")
    same(host["original_test_source"]["compiled"],False,"Kernel test file must not be compiled")
    same(host["original_test_source"]["executed"],False,"Kernel test data is not execution evidence")
    same(host["original_test_source"]["extracted_rows"],108,"Wrong original decimal row count")
    same(host["host_wrapper"]["local_path"],str(WRAPPER.relative_to(ROOT)),"Wrong C wrapper")
    same(host["host_wrapper"]["exports"],list(ORACLE_NAMES),"Wrong C export list")
    same(host["host_wrapper"]["physical_words_per_algorithm"],5,"Wrong physical argument count")
    same(host["shim_include_directory"],str(SHIM.relative_to(ROOT)),"Wrong shim directory")
    same(host["original_call_observation"]["accepted_entries"],1,"Wrong admitted entry count")
    same(host["original_call_observation"]["refused_entries"],0,"Wrong refused entry count")
    same(host["original_call_observation"]["observation_export"],GETTER_EXPORT,"Wrong getter")
    same(host["original_call_observation"]["warning_request_counter_present"],False,"No WARN counter exists")
    same(host["host_environment"]["plain_char_unsigned"],True,"Captured-byte C environment changed")
    shims={str(path.relative_to(ROOT)):path for path in SHIM.rglob("*") if path.is_file()}
    expected_shims=["asm/div64.h","linux/args.h","linux/compiler.h","linux/const.h",
                   "linux/ctype.h","linux/errno.h","linux/export.h","linux/kstrtox.h",
                   "linux/limits.h","linux/math.h","linux/math64.h","linux/minmax.h",
                   "linux/overflow.h","linux/types.h","linux/uaccess.h","uapi/linux/errno.h",
                   "uapi/linux/kernel.h","uapi/linux/types.h"]
    same(sorted(str(path.relative_to(SHIM)) for path in shims.values()),expected_shims,"Wrong shim set")
    same(len(host["host_shims"]),18,"Wrong shim record count")
    same(sorted(row["local_path"] for row in host["host_shims"]),sorted(shims),"Wrong shim inventory")
    for row in [host["host_wrapper"],host["documentation"],host["case_source"],
                host["adapter_abi"],host["original_test_data"],*host["host_shims"]]:
        path=ROOT/row["local_path"];raw=path.read_bytes()
        same(len(raw),row["bytes"],"Host/corpus input size changed")
        same(native.sha(raw),row["sha256"],"Host/corpus input SHA changed")
        same(hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest(),row["git_blob"],
             "Host/corpus input Git identity changed")
    files={"kstrtodec64_v1_locked/"+name:originals[name] for name in sources+headers}
    files["oracle.c"]=WRAPPER.read_bytes()
    for path in shims.values():files["include/"+str(path.relative_to(SHIM))]=path.read_bytes()
    same(len(files),31,"Exactly 31 explicit original/wrapper/shim inputs required")
    same(sorted(host["compile_input_layout"]),sorted(files),"Host compile layout differs")
    for name,row in host["compile_input_layout"].items():
        raw=files[name]
        same((ROOT/row["local_path"]).read_bytes().hex(),raw.hex(),"Compile input bytes differ")
        same(len(raw),row["bytes"],"Compile input length differs")
        same(native.sha(raw),row["sha256"],"Compile input SHA differs")
        same(hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest(),row["git_blob"],
             "Compile input Git identity differs")
    return files

def reference_argv(compiler,output):
    return [str(compiler),"-std=gnu11","-O2","-funsigned-char","-fno-builtin","-fno-strict-aliasing",
            "-fno-stack-protector","-fvisibility=hidden","-nostdinc","-nostdlib",
            "-shared","-fPIC","-Wl,--no-undefined","-Wl,-Bsymbolic",
            "-Wl,--build-id=none","-Wl,-z,noexecstack",
            "-MD","-MF",str(output/"oracle.d"),"-MT",DEPENDENCY_TARGET,
            "-I"+str(output/"include"),"-o",str(output/"linux-kstrtodec64.so"),
            str(output/"oracle.c")]

def bind_reference(library):
    for name in ORACLE_MAP.values():
        function=getattr(library,name)
        function.argtypes=[C.c_void_p,C.c_uint64,C.c_uint64,C.c_void_p,C.c_uint64]
        function.restype=C.c_uint64
    getter=getattr(library,GETTER_EXPORT);getter.argtypes=[];getter.restype=C.c_uint64

def dependency_paths(raw,output,files):
    """Parse one literal GCC Make dependency rule; no Make evaluation is allowed."""
    native.require(type(raw) is bytes and b"\0" not in raw,"Invalid dependency bytes")
    text=raw.decode("utf-8").replace("\\\n","")
    prefix=DEPENDENCY_TARGET+":"
    native.require(text.startswith(prefix),"Wrong C dependency target")
    text=text[len(prefix):]
    tokens=[];word=[];index=0
    while index<len(text):
        char=text[index]
        if char=="\\":
            index+=1
            native.require(index<len(text) and text[index] not in "\r\n","Invalid dependency escape")
            word.append(text[index])
        elif char=="$":
            native.require(index+1<len(text) and text[index+1]=="$","Make expansion is forbidden")
            word.append("$");index+=1
        elif char in "#:":
            raise ValueError("Comments and extra dependency rules are forbidden")
        elif char.isspace():
            if word:tokens.append("".join(word));word=[]
        else:word.append(char)
        index+=1
    if word:tokens.append("".join(word))
    native.require(bool(tokens),"Empty compiler dependencies")
    native.require(all(Path(token).is_absolute() for token in tokens),"Absolute compiler inputs required")
    resolved=sorted({str(Path(token).resolve()) for token in tokens})
    expected=sorted(str((output/name).resolve()) for name in files)
    same(resolved,expected,"Actual C dependency set differs from the 31 retained inputs")
    return dict(target=DEPENDENCY_TARGET,raw_tokens=tokens,resolved_paths=resolved,
                resolved_count=len(resolved),relative_inputs=sorted(files))

def dependency_manifest(output,files):
    path=output/"oracle.d";raw=path.read_bytes()
    parsed=dependency_paths(raw,output,files)
    return dict(file=identity(path),**parsed,
                inputs={name:identity(output/name) for name in sorted(files)})

def inspect_reference(path):
    parsed=native.inspect_oracle_library(path,ORACLE_NAMES)
    symbols=parsed["sections"][".dynsym"]["data"];strings=parsed["sections"][".dynstr"]["data"]
    exports=[]
    for at in range(0,len(symbols),24):
        name,info,visibility,section,value,size=struct.unpack_from("<IBBHQQ",symbols,at)
        if info>>4 in (1,2) and section and visibility in (0,3):
            exports.append(strings[name:].split(b"\0",1)[0].decode())
    same(sorted(exports),sorted(ORACLE_NAMES),"Unexpected original C dynamic export")
    return parsed

def c_check(address,original):
    same(C.string_at(address,len(original)).hex(),original.hex(),"Actual loaded C text changed")

def linux_reference(output):
    output.mkdir(exist_ok=False);files=reference_files()
    for name,raw in files.items():
        path=output/name;path.parent.mkdir(parents=True,exist_ok=True)
        with path.open("xb") as stream:stream.write(raw)
    cc=shutil.which("cc");native.require(cc is not None,"Host C compiler required")
    cc=Path(cc).resolve();argv=reference_argv(cc,output)
    process=subprocess.run(argv,capture_output=True,timeout=90,env=REFERENCE_ENV)
    (output/"compile.stdout").write_bytes(process.stdout)
    (output/"compile.stderr").write_bytes(process.stderr)
    receipt=dict(schema="heptakernel.linux-kstrtodec64-host-oracle.v1",
                 status="COMPILED" if process.returncode==0 and not process.stdout and not process.stderr else "FAIL",
                 output=str(output),upstream_commit=LINUX_COMMIT,argv=argv,environment=REFERENCE_ENV,
                 exit_code=process.returncode,compiler=identity(cc),
                 files={name:identity(output/name) for name in files},
                 stdout=identity(output/"compile.stdout"),stderr=identity(output/"compile.stderr"),
                 dependency_file=identity(output/"oracle.d") if (output/"oracle.d").is_file() else None)
    saved(output/"compile-receipt.json",receipt)
    native.require(process.returncode==0 and not process.stdout and not process.stderr,
                   "Original Linux compilation failed")
    receipt["dependency_manifest"]=dependency_manifest(output,files)
    same(receipt["dependency_file"],receipt["dependency_manifest"]["file"],"Dependency file changed")
    path=output/"linux-kstrtodec64.so";parsed=inspect_reference(path)
    loaded=C.CDLL(str(path));bind_reference(loaded)
    section=parsed["sections"][".text"]
    first=C.cast(getattr(loaded,ORACLE_NAMES[0]),C.c_void_p).value
    address=first-parsed["symbols"][ORACLE_NAMES[0]]["value"]+section["address"]
    raw=C.string_at(address,len(section["data"]))
    same(raw.hex(),section["data"].hex(),"Loaded original C text differs")
    (output/"loaded.text").write_bytes(raw)
    receipt.update(status="PASS",library=identity(path),loaded_text=identity(output/"loaded.text"),
                   load_address=address,loaded_text_bound_to_elf=True)
    saved(output/"report.json",receipt)
    return loaded,address,raw,receipt

def verify_reference(receipt):
    output=Path(receipt["output"])
    same(receipt["status"],"PASS","Incomplete Linux reference")
    same(receipt["upstream_commit"],LINUX_COMMIT,"Linux reference commit changed")
    for name in ("compiler","library","stdout","stderr","loaded_text"):
        same(identity(receipt[name]["path"]),receipt[name],"Changed Linux "+name)
    same(receipt["argv"],reference_argv(receipt["compiler"]["path"],output),"Changed Linux compile command")
    same(receipt["environment"],REFERENCE_ENV,"Changed C compile environment")
    same(receipt["exit_code"],0,"Failed C compilation")
    native.require(not Path(receipt["stdout"]["path"]).read_bytes() and
                   not Path(receipt["stderr"]["path"]).read_bytes(),"C compile stream changed")
    files=reference_files()
    same(receipt["files"],{name:identity(output/name) for name in files},"Changed compile input set")
    for name,raw in files.items():same((output/name).read_bytes().hex(),raw.hex(),"Changed C input "+name)
    same(receipt["dependency_manifest"],dependency_manifest(output,files),"Changed actual C dependencies")
    same(receipt["dependency_file"],receipt["dependency_manifest"]["file"],"Dependency identity mismatch")
    parsed=inspect_reference(receipt["library"]["path"])
    same(Path(receipt["loaded_text"]["path"]).read_bytes().hex(),
         parsed["sections"][".text"]["data"].hex(),"Saved C loaded text differs")
    same(receipt["loaded_text_bound_to_elf"],True,"Missing C text binding")

def source_snapshot(output):
    result=inputs()
    for name,row in result.items():
        raw=(ROOT/name).read_bytes()
        same(len(raw),row["bytes"],"Source changed before snapshot")
        same(native.sha(raw),row["sha256"],"Source changed before snapshot")
        destination=output/"source-inputs"/name
        destination.parent.mkdir(parents=True,exist_ok=True)
        with destination.open("xb") as stream:stream.write(raw)
    return result

def load_record(loaded,directory,stem):
    raw=C.string_at(loaded.address,len(loaded.text))
    same(raw.hex(),loaded.text.hex(),"Actual loaded complete text differs")
    path=directory/(stem+".before.text");path.write_bytes(raw)
    return dict(library=identity(loaded.report["library"]["path"]),
                load_address=loaded.address,before=identity(path),after=None)

def finish_load(loaded,record,directory,stem):
    loaded.check()
    raw=C.string_at(loaded.address,len(loaded.text))
    path=directory/(stem+".after.text");path.write_bytes(raw)
    record["after"]=identity(path)
    same(raw.hex(),loaded.text.hex(),"Actual loaded complete text changed")

def verify_load(row,build):
    same(row["library"],build["library"],"Loaded library binding changed")
    native.require(type(row["load_address"]) is int and 0<row["load_address"]<1<<64,
                   "Invalid observed text address")
    parsed=native.elf(Path(build["library"]["path"]).read_bytes())
    text=parsed["sections"][".text"]["data"]
    for key in ("before","after"):
        same(identity(row[key]["path"]),row[key],"Changed actual loaded text file")
        same(Path(row[key]["path"]).read_bytes().hex(),text.hex(),"Saved loaded text differs from ELF")

def artifacts(output):
    return {str(p.relative_to(output)):identity(p) for p in sorted(output.rglob("*"))
            if p.is_file() and p!=output/"report.json"}

def verify_build_reference(reference,exports,source):
    same(identity(reference["path"]),reference,"Build report identity changed")
    build=strict(Path(reference["path"]).read_bytes())
    same(build["source"],source,"Build source binding differs")
    same(build["exports"],exports,"Build exports differ")
    return build

def invoke_buffer(events,counts,phase,index,entry,case,pair,function):
    before=pair_snapshot(pair);arguments=physical_arguments(case,before)
    common=dict(phase=phase,index=index,entry=entry,arguments=arguments)
    events.write(encoded(dict(common,event="attempt",buffers=before))+"\n");events.flush()
    result=int(function(*arguments))
    exact_u64(result,"Actual target return outside u64");counts[phase]+=1
    after=pair_snapshot(pair)
    events.write(encoded(dict(common,event="return",result=result,buffers=after))+"\n");events.flush()
    return dict(result=result,output_hex=root_hex(after["output"]),buffers=dict(before=before,after=after))

def invoke_getter(events,counts,phase,index,function):
    common=dict(phase=phase,index=index,entry=GETTER_EXPORT,arguments=[],buffers=None)
    events.write(encoded(dict(common,event="attempt"))+"\n");events.flush()
    result=int(function())
    exact_u64(result,"Actual getter return outside u64");counts[phase]+=1
    events.write(encoded(dict(common,event="return",result=result))+"\n");events.flush()
    return result

def call_triplet(loaded,oracle,c_address,c_text,events,counts,phase,index,case,buffer_index):
    hia_pair=buffer_pair(case,buffer_index,"hia");linux_pair=buffer_pair(case,buffer_index,"linux")
    verify_disjoint(dict(buffers=dict(before=pair_snapshot(hia_pair))),
                    dict(buffers=dict(before=pair_snapshot(linux_pair))))
    loaded.check();c_check(c_address,c_text)
    hia=invoke_buffer(events,counts,phase+"-HIA",index,case["export"],case,hia_pair,loaded[case["export"]])
    original=invoke_buffer(events,counts,phase+"-wrapper",index,ORACLE_MAP[case["export"]],
                           case,linux_pair,getattr(oracle,ORACLE_MAP[case["export"]]))
    # No other wrapper or HIA entry executes between this original call and its getter.
    word=invoke_getter(events,counts,phase+"-getter",index,getattr(oracle,GETTER_EXPORT))
    same(pair_snapshot(linux_pair),original["buffers"]["after"],"Getter changed captured/output storage")
    same(pair_snapshot(hia_pair),hia["buffers"]["after"],"Original C changed independent HIA storage")
    loaded.check();c_check(c_address,c_text)
    return hia,linux_observation(original,word)

def verify_event_pair(stream,phase,index,entry,arguments,result,before=None,after=None):
    common=dict(phase=phase,index=index,entry=entry,arguments=list(arguments))
    wanted=(dict(common,event="attempt",buffers=before),
            dict(common,event="return",result=result,buffers=after))
    for event in wanted:
        raw=stream.readline();native.require(bool(raw),"Missing actual call event")
        same(strict(raw),event,"Changed actual call event, raw arguments, complete buffers or order")

def verify_triplet_events(events,phase,index,case,row):
    hia=row["hia"];linux=row["linux"]
    verify_event_pair(events,phase+"-HIA",index,case["export"],
        physical_arguments(case,hia["buffers"]["before"]),hia["result"],
        hia["buffers"]["before"],hia["buffers"]["after"])
    verify_event_pair(events,phase+"-wrapper",index,ORACLE_MAP[case["export"]],
        physical_arguments(case,linux["buffers"]["before"]),linux["result"],
        linux["buffers"]["before"],linux["buffers"]["after"])
    verify_event_pair(events,phase+"-getter",index,GETTER_EXPORT,[],linux["observations"])

def verify_control_observation(row,index,case):
    correct=model(case);public=public_case(case,True)
    wrong=(case["wrong_return_code"],case["wrong_output_hex"])
    native.require(wrong!=(correct["return_code"],correct["output_hex"]) and correct["original_entries"]==1,
                   "Incorrect template lacks an admitted distinguishing witness")
    native.require(type(row) is dict and set(row)==set(public)|{
        "index","variant","model","hia","linux","discrepancy_detected"},"Unexpected control observation")
    same({k:row[k] for k in set(public)|{"index","variant","model","discrepancy_detected"}},
         dict(index=index,variant=case["variant"],**public,model=correct,discrepancy_detected=True),
         "Incorrect witness metadata, independent model or discrepancy flag differs")
    verify_target(row["hia"],case,4505+index,"hia",*wrong)
    linux=row["linux"]
    native.require(type(linux) is dict and set(linux)=={
        "result","output_hex","buffers","observations","original_entries","warning_requests"},
        "Unexpected control original observation")
    base={k:linux[k] for k in ("result","output_hex","buffers")}
    verify_target(base,case,4505+index,"linux",correct["return_code"],correct["output_hex"])
    same(linux,linux_observation(base,1),"Incorrect control must enter the correct original once")
    verify_disjoint(row["hia"],linux)
    return wrong

def controls(output,args,exports,reference,c_address,c_text,events,counts):
    specifications=list(catalog.controls())
    same([case["variant"] for case in specifications],list(VARIANTS),"Wrong incorrect implementation schedule")
    result=[]
    for index,case in enumerate(specifications):
        variant=case["variant"];directory=output/"controls"/variant
        directory.mkdir(parents=True,exist_ok=False)
        source=directory/"incorrect.hepta";source.write_bytes(author.generate(variant))
        build=native.build(directory/"build",source,exports,args.core_compiler,args.disjoint_compiler_dir)
        loaded=native.Loaded(build);record=load_record(loaded,directory,"hia")
        hia,linux=call_triplet(loaded,reference,c_address,c_text,events,counts,"incorrect",index,case,4505+index)
        row=dict(index=index,variant=variant,**public_case(case,True),model=model(case),hia=hia,linux=linux,
                 discrepancy_detected=(hia["result"],hia["output_hex"])!=(linux["result"],linux["output_hex"]))
        observation=directory/"observation.json";saved(observation,row)
        verify_control_observation(row,index,case)
        finish_load(loaded,record,directory,"hia")
        result.append(dict(variant=variant,source=identity(source),build=identity(directory/"build/report.json"),
                           loaded=record,observation=identity(observation)))
    return result

def verify_controls(rows,exports):
    specifications=list(catalog.controls())
    same(len(rows),3,"Incorrect implementation count differs")
    same([case["variant"] for case in specifications],list(VARIANTS),"Wrong incorrect implementation schedule")
    observations=[]
    for index,(row,case) in enumerate(zip(rows,specifications,strict=True)):
        same(row["variant"],case["variant"],"Incorrect implementation order differs")
        for key in ("source","build","observation"):
            same(identity(row[key]["path"]),row[key],"Changed incorrect implementation artifact")
        same(Path(row["source"]["path"]).read_bytes().hex(),
             author.generate(case["variant"]).hex(),"Incorrect source is not deterministic variant")
        build=verify_build_reference(row["build"],exports,row["source"])
        native.verify_build(build);verify_load(row["loaded"],build)
        observed=strict(Path(row["observation"]["path"]).read_bytes())
        verify_control_observation(observed,index,case);observations.append(observed)
    return specifications,observations

def verify_inputs(report):
    output=Path(report["output"])
    for name,row in report["inputs"].items():
        path=Path(name)
        native.require(not path.is_absolute() and all(part not in ("..",".","") for part in name.split("/")),
                       "Invalid source-relative path")
        same(identity(ROOT/path),row,"Source identity changed")
        same((output/"source-inputs"/path).read_bytes().hex(),(ROOT/path).read_bytes().hex(),
             "Source snapshot changed")
    same(report["inputs"],inputs(),"Source closure changed")

def ordinary_summary(rows):
    families=Counter();by_export=Counter();categories=Counter();alignments=Counter()
    accepted=refused=entries=warnings=success=changed=0
    for row in rows:
        families[row["family"]]+=1;by_export[row["export"]]+=1;categories[row["classification"]]+=1
        predicted=row["model"]["original_entries"];accepted+=predicted;refused+=1-predicted
        entries+=row["linux"]["original_entries"];warnings+=row["linux"]["warning_requests"]
        success+=int(row["hia"]["result"]==0)
        changed+=int(row["hia"]["output_hex"]!=row["initial_output_hex"])
        memory=row["hia"]["buffers"]["before"]
        alignments[str(memory["input"]["alignment"])+"/"+str(memory["output"]["alignment"])]+=1
    return dict(calls=len(rows),accepted=accepted,refused=refused,success=success,
                error_returns=len(rows)-success,admitted_error_returns=accepted-success,
                families=dict(families),by_export=dict(by_export),classifications=dict(categories),
                original_entries=entries,warning_requests=warnings,changed_output_roots=changed,
                observed_alignment_pairs=dict(alignments),independent_guarded_allocations=4*len(rows))

def verify_ordinary_records(stream,events):
    rows=[];seen_ids=set();seen_arguments=set()
    for index,case in enumerate(catalog.cases()):
        line=stream.readline();native.require(bool(line),"Missing ordinary observation")
        row=strict(line);verify_observation(row,index,case)
        native.require(case["id"] not in seen_ids,"Duplicate case ID");seen_ids.add(case["id"])
        key=(case["export"],case["captured_hex"],case["raw_scale"],case["initial_output_hex"])
        native.require(key not in seen_arguments,"Duplicate complete ordinary tuple");seen_arguments.add(key)
        verify_triplet_events(events,"ordinary",index,case,row);rows.append(row)
    same(stream.read(),"","Trailing ordinary observations")
    summary=ordinary_summary(rows)
    same(summary["calls"],4505,"Incomplete fixed ordinary schedule")
    same(summary["by_export"],{UNSIGNED:2263,SIGNED:2242},"Wrong ordinary export schedule")
    same((summary["accepted"],summary["refused"],summary["success"]),(4433,72,731),
         "Wrong admitted/refused/success schedule")
    same(summary["original_entries"],4433,"Wrong admitted original entry count")
    same(summary["warning_requests"],0,"Unexpected high-word observation")
    same(sorted(summary["observed_alignment_pairs"]),sorted(str(i)+"/"+str(j) for i in range(8) for j in range(8)),
         "Incomplete observed input/output alignment cross-product")
    return summary

def counts_summary(ordinary,control_rows):
    same(len(control_rows),3,"Incomplete incorrect implementation observations")
    total=ordinary["calls"]+len(control_rows)
    entries=ordinary["original_entries"]+sum(row["linux"]["original_entries"] for row in control_rows)
    warnings=ordinary["warning_requests"]+sum(row["linux"]["warning_requests"] for row in control_rows)
    phases={phase+"-"+kind:count for phase,count in
            (("ordinary",ordinary["calls"]),("incorrect",len(control_rows)))
            for kind in ("HIA","wrapper","getter")}
    return dict(ordinary_calls=ordinary["calls"],subject_calls=ordinary["calls"],total_hia_calls=total,
                protected_calls=0,incorrect_variant_calls=len(control_rows),
                linux_wrapper_calls=total,linux_getter_calls=total,
                linux_original_algorithm_entries=entries,linux_warning_requests=warnings,
                ordinary_summary=ordinary,actual_native_entry_calls=3*total,actual_call_events=6*total,
                independent_guarded_allocations=4*total,phase_counts=phases)

def verify_report(report):
    same(report["schema"],SCHEMA,"Wrong schema");same(report["status"],"PASS","Incomplete run")
    same(report["scope"],SCOPE,"Scope changed")
    same(report["literal_checks"],literal_checks(),"Literal checks changed")
    same(report["independent_properties"],properties(),"Independent model properties changed")
    abi=contract();output=Path(report["output"])
    same(abi["exports"],abi_exports(),"Wrong view/scalar ABI")
    verify_inputs(report)
    same(identity(report["python"]["path"]),report["python"],"Python changed")
    build=verify_build_reference(report["build_report"],abi["exports"],identity(author.SOURCE))
    native.verify_build(build);verify_load(report["loaded_subject"],build)
    verify_reference(report["linux_reference"]);verify_load(report["loaded_linux"],report["linux_reference"])
    for name in ("journal","call_events"):
        same(identity(report[name]["path"]),report[name],"Changed actual "+name)
    with gzip.open(report["journal"]["path"],"rt",encoding="utf-8") as stream, \
         gzip.open(report["call_events"]["path"],"rt",encoding="utf-8") as events:
        ordinary=verify_ordinary_records(stream,events)
        specifications,observations=verify_controls(report["controls"],abi["exports"])
        for index,(case,row) in enumerate(zip(specifications,observations,strict=True)):
            verify_triplet_events(events,"incorrect",index,case,row)
        same(events.read(),"","Trailing actual call events")
    summary=counts_summary(ordinary,observations)
    for name,value in summary.items():same(report[name],value,"Changed observation summary "+name)
    same(report["phase_counts_observed"],summary["phase_counts"],"Actual phase counts changed")
    same(report["correct_build_reused"],True,"Correct build must be explicitly reused")
    same(report["artifacts"],artifacts(output),"Artifact inventory changed")
    return dict(status="PASS",saved_ordinary_calls=ordinary["calls"],saved_protected_calls=0,
                saved_incorrect_calls=3,saved_total_hia_calls=summary["total_hia_calls"],
                saved_linux_wrapper_calls=summary["linux_wrapper_calls"],
                saved_linux_getter_calls=summary["linux_getter_calls"],
                saved_original_algorithm_entries=summary["linux_original_algorithm_entries"],
                saved_warning_requests=summary["linux_warning_requests"],
                saved_actual_native_entry_calls=summary["actual_native_entry_calls"],
                saved_actual_call_events=summary["actual_call_events"],
                saved_independent_guarded_allocations=summary["independent_guarded_allocations"],
                saved_by_export=ordinary["by_export"],saved_classifications=ordinary["classifications"],
                static_builds_recomputed=4,static_export_paths_recomputed=8,
                original_C_dependency_files=31,new_subject_calls=0,new_linux_wrapper_calls=0,
                new_linux_getter_calls=0,new_compiler_calls=0,new_library_loads=0)

def campaign(args):
    output=args.output.resolve();output.mkdir(parents=True,exist_ok=False);counts=Counter()
    report=dict(schema=SCHEMA,status="FAIL",output=str(output),scope=SCOPE,
                python=identity(sys.executable),correct_build_reused=True)
    try:
        abi=contract();same(abi["exports"],abi_exports(),"Wrong view/scalar ABI")
        report["literal_checks"]=literal_checks();report["independent_properties"]=properties()
        build_path=args.build_report.resolve();build=strict(build_path.read_bytes())
        same(build["source"],identity(author.SOURCE),"Wrong existing source")
        same(build["exports"],abi["exports"],"Wrong existing exports")
        native.verify_build(build)
        report["build_report"]=identity(build_path);report["inputs"]=source_snapshot(output)
        loaded=native.Loaded(build);subject_load=load_record(loaded,output,"loaded-subject")
        oracle,c_address,c_text,reference=linux_reference(output/"linux-reference")
        report["linux_reference"]=reference
        c_before=output/"loaded-linux.before.text";c_before.write_bytes(C.string_at(c_address,len(c_text)))
        ordinary_rows=[];journal=output/"observations.jsonl.gz";event_path=output/"call-events.jsonl.gz"
        with gzip.open(journal,"xt",encoding="utf-8") as stream, \
             gzip.open(event_path,"xt",encoding="utf-8") as events:
            for index,case in enumerate(catalog.cases()):
                hia,linux=call_triplet(loaded,oracle,c_address,c_text,events,counts,"ordinary",index,case,index)
                row=dict(index=index,**public_case(case),model=model(case),hia=hia,linux=linux)
                stream.write(encoded(row)+"\n");stream.flush()
                verify_observation(row,index,case);ordinary_rows.append(row)
            report["controls"]=controls(output,args,abi["exports"],oracle,c_address,c_text,events,counts)
        control_rows=[strict(Path(row["observation"]["path"]).read_bytes()) for row in report["controls"]]
        summary=counts_summary(ordinary_summary(ordinary_rows),control_rows)
        same(dict(counts),summary["phase_counts"],"Actual call count differs from recorded observations")
        report.update(summary,journal=identity(journal),call_events=identity(event_path),phase_counts_observed=dict(counts))
        finish_load(loaded,subject_load,output,"loaded-subject");report["loaded_subject"]=subject_load
        c_check(c_address,c_text)
        c_after=output/"loaded-linux.after.text";c_after.write_bytes(C.string_at(c_address,len(c_text)))
        report["loaded_linux"]=dict(library=reference["library"],load_address=c_address,
                                   before=identity(c_before),after=identity(c_after))
        same(report["inputs"],inputs(),"Inputs changed during qualification")
        report["artifacts"]=artifacts(output);report["status"]="PASS";answer=verify_report(report)
    except BaseException as error:
        report.update(status="FAIL",error=repr(error),phase_counts_observed=dict(counts),artifacts=artifacts(output));raise
    finally:saved(output/"report.json",report)
    print(encoded(answer))

def build_correct(args):
    native.require(args.build_report is None,"Build-only mode cannot reuse a report")
    abi=contract();same(abi["exports"],abi_exports(),"Wrong view/scalar ABI")
    report=native.build(args.output,author.SOURCE,abi["exports"],
                        args.core_compiler,args.disjoint_compiler_dir)
    print(encoded(dict(status=report["status"],build_report=identity(args.output/"report.json"),
                       subject_compiler_invocations=report["subject_compiler_invocations"],
                       gate_compiler_invocations=report["gate_compiler_invocations"],
                       subject_calls=0,subject_library_loads=0)))

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--core-compiler",type=Path,required=True)
    parser.add_argument("--disjoint-compiler-dir",type=Path,required=True)
    parser.add_argument("--build-report",type=Path)
    parser.add_argument("--build-only",action="store_true")
    parser.add_argument("--output",type=Path,required=True)
    args=parser.parse_args()
    if args.build_only:build_correct(args)
    else:
        native.require(args.build_report is not None,"A frozen correct build report is required")
        campaign(args)
if __name__=="__main__":main()
