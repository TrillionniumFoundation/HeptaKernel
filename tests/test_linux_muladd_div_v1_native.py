#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify ordinary scalar HIA generic multiply/add/divide arithmetic against unchanged Linux C."""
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
import author_linux_muladd_div_v1 as author
import linux_muladd_div_v1_cases as catalog
import hia_primitives_native as native
SCHEMA="heptakernel.linux-muladd-div-native.v1"
LOCK=ROOT/"compatibility/native-linux-muladd-div-v1-linux-source-lock.json"
HOST_LOCK=ROOT/"compatibility/native-linux-muladd-div-v1-host-reference-lock.json"
REF=ROOT/"tests/linux_reference/muladd_div_v1_locked"
SHIM=ROOT/"tests/linux_reference/muladd_div_v1_shim"
WRAPPER=ROOT/"tests/linux_reference/muladd_div_v1.c"
LINUX_COMMIT="7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
ADD="native_linux_mul_u64_add_u64_div_u64_v1"
DIVIDE="native_linux_mul_u64_u64_div_u64_v1"
ROUNDUP="native_linux_mul_u64_u64_div_u64_roundup_v1"
EXPORTS=(ADD,DIVIDE,ROUNDUP)
ARITIES={ADD:4,DIVIDE:3,ROUNDUP:3}
ORACLE_MAP={ADD:"reference_linux_mul_u64_add_u64_div_u64_v1",
            DIVIDE:"reference_linux_mul_u64_u64_div_u64_v1",
            ROUNDUP:"reference_linux_mul_u64_u64_div_u64_roundup_v1"}
GETTER_EXPORT="reference_linux_muladd_div_observations_v1"
ORACLE_NAMES=tuple(ORACLE_MAP.values())+(GETTER_EXPORT,)
VARIANTS=("drop-add-carry","drop-remainder-carry","roundup-drop-addend")
REFERENCE_ENV={"PATH":"/usr/bin:/bin","LC_ALL":"C"}
DEPENDENCY_TARGET="heptakernel-muladd-reference"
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
SCOPE=dict(scalar_argument_words_by_export=ARITIES,input_buffers=0,
           buffer_root_bytes=0,guard_bytes=0,protected_calls=0,guest_calls=0,
           default_runtime_adopted=False,physical_memory_operations=False,
           original_C_userspace_only=True,undefined_original_calls_on_refusal=0,
           wrapper_entry_counter_observed=True,warning_upper_word_observed=True,
           warning_request_counter_present=False,
           serial_wrapper_getter_pairing=True,counter_thread_safety_claimed=False,
           kernel_warning_output_integrated=False,
           original_entry_admission="d>0 independently of returned value",
           legal_maximum_and_refusal_share_value=True,exact_numerator_bits=128,
           generic_LP64_only=True,actual_C_dependency_files=15,full_linux_acceptance="HOLD")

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



def inputs():
    paths={Path(__file__).resolve(),Path(author.__file__).resolve(),Path(catalog.__file__).resolve(),
           Path(native.__file__).resolve(),author.SOURCE,author.ABI,LOCK,HOST_LOCK,WRAPPER,
           ROOT/"tests/replay_linux_muladd_div_v1.py",ROOT/"tools/linux_muladd_div_v1.mk"}
    paths.update(REF.rglob("*"));paths.update(SHIM.rglob("*"))
    paths.update((ROOT/"compatibility").glob("hia*-lock.json"))
    paths.add(ROOT/"compatibility/disk-init-boot-stack-abi.json")
    paths.add(ROOT/"src/hia_view_prelink.hepta")
    paths.add(ROOT/"src/hia_view_prelink24.hepta")
    paths.update(ROOT/name for name in QUALIFICATION_INPUTS)
    pending=[p for p in paths if p.suffix==".py" and p.is_file()];visited=set()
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
    return {str(p.resolve().relative_to(ROOT)):identity(p) for p in sorted(paths) if p.is_file()}

def literal_checks():
    return catalog.literal_checks()

def properties():
    return catalog.independent_properties()

def abi_exports():
    return {name:dict(parameters=[1]*ARITIES[name],effects=8) for name in EXPORTS}

def exact_u64(value,message):
    native.require(type(value) is int and 0<=value<=MASK64,message)
    return value

def public_case(case,control=False):
    fields={"id","family","export","arguments"}
    native.require(type(case) is dict and set(case)==fields|({"variant","wrong_result"} if control else set()),
                   "Unexpected scalar case fields")
    native.require(type(case["id"]) is str and case["id"] and
                   type(case["family"]) is str and case["family"],"Exact case labels required")
    native.require(type(case["export"]) is str and case["export"] in EXPORTS,"Wrong HIA export")
    arguments=case["arguments"]
    native.require(type(arguments) is list and len(arguments)==ARITIES[case["export"]],
                   "Wrong scalar argument arity")
    for value in arguments:exact_u64(value,"Exact full raw u64 argument required")
    if control:
        native.require(type(case["variant"]) is str and case["variant"] in VARIANTS,
                       "Wrong incorrect implementation label")
        exact_u64(case["wrong_result"],"Exact incorrect return required")
    return dict(id=case["id"],family=case["family"],export=case["export"],
                arguments=list(arguments),oracle_entry=ORACLE_MAP[case["export"]],
                classification=catalog.classification(case["export"],arguments))

def model(case):
    public_case(case,"variant" in case)
    return exact_u64(catalog.expected(case["export"],case["arguments"]),
                     "Independent scalar model did not return u64")

def linux_observation(result,observations):
    exact_u64(result,"Exact original C return required")
    exact_u64(observations,"Exact original C observation word required")
    return dict(result=result,observations=observations,
                original_entries=observations&MASK32,warning_requests=observations>>32)

def wanted_linux(result,case):
    return linux_observation(result,catalog.original_entries(case["export"],case["arguments"]))

def verify_observation(row,index,case):
    wanted=model(case)
    same(row,dict(index=index,**public_case(case),model=wanted,result=wanted,
                  linux=wanted_linux(wanted,case)),
         "Actual HIA/C return, entry/WARN observation, raw input, label or order differs")
    return wanted









def reference_files():
    lock=strict(LOCK.read_bytes());host=strict(HOST_LOCK.read_bytes())
    same(lock,author.source_lock(),"Original source lock differs from deterministic author")
    for value in (lock,host):
        same(value["commit"],LINUX_COMMIT,"Wrong Linux commit")
        same(value["repository"],"gregkh/linux","Wrong Linux repository")
    names=["lib/math/div64.c","include/linux/math64.h","include/vdso/math64.h",
           "include/asm-generic/div64.h"]
    same([row["upstream_path"] for row in lock["files"]],names,"Wrong original source set/order")
    originals={}
    for row in lock["files"]:
        name=row["upstream_path"];path=ROOT/row["local_path"]
        native.require(type(name) is str and not Path(name).is_absolute() and
                       all(part not in ("",".","..") for part in name.split("/")),
                       "Invalid fixed Linux path")
        native.require(path.resolve()==(REF/name).resolve(),"Wrong original Linux location")
        native.require(name not in originals,"Duplicate fixed Linux source")
        raw=path.read_bytes()
        same(len(raw),row["bytes"],"Wrong original source length")
        same(native.sha(raw),row["sha256"],"Wrong original source SHA256")
        same(hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest(),
             row["git_blob"],"Wrong original source Git identity")
        originals[name]=raw
    same(native.sha(originals["lib/math/div64.c"]),catalog.SOURCE_SHA256,
         "Catalog does not bind the original C")
    same(host["source_lock"],dict(local_path=str(LOCK.relative_to(ROOT)),
                                 bytes=LOCK.stat().st_size,sha256=native.sha(LOCK.read_bytes())),
         "Host/source lock binding differs")
    same(host["compiled_originals"],names[:1],"Wrong original translation units")
    same(host["compiled_original_headers"],names[1:],"Wrong compiled original headers")
    same(host["included_original"],lock["files"][0],"Included original differs")
    same(host["included_original_headers"],lock["files"][1:],"Included headers differ")
    same(host["host_environment"],{
             "BITS_PER_ITER":32,"BITS_PER_LONG":64,"CHAR_BIT":8,"CONFIG_ARCH_SUPPORTS_INT128":1,
             "__LONG_WIDTH__":64,"__SIZEOF_INT128__":16,"byte_order":"little",
             "u128_bits":128,"u32_bits":32,"u64_bits":64,"uint64_t_bits":64,
             "unsigned_int_bits":32,"unsigned_long_bits":64,"unsigned_long_long_bits":64},
         "Wrong scalar C host widths or generic selection")
    for key,value in dict(getter=GETTER_EXPORT,accepted_expected_entries=1,refused_expected_entries=0,
                          expected_warning_requests=0,serial_wrapper_getter_pairing_required=True,
                          thread_safe=False,kernel_warning_output_integrated=False,
                          accepted_U64MAX_must_report_one=True,
                          admission_rule="d>0, independent of the returned value").items():
        same(host["original_call_observation"][key],value,"Wrong original-entry observation contract")
    same(host["result_does_not_identify_admission"],True,"Result must not determine admission")
    same(host["sentinel_disjoint_from_every_valid_result"],False,"Sentinel overlap is required")
    same(host["original_source_modifications"],[],"Original Linux text must remain unchanged")
    same(host["host_wrapper"]["local_path"],str(WRAPPER.relative_to(ROOT)),"Wrong C wrapper")
    same(host["host_wrapper"]["exports"],list(ORACLE_NAMES),"Wrong C exports")
    same(host["shim_include_directory"],str(SHIM.relative_to(ROOT)),"Wrong shim directory")
    expected_shims={str(path.relative_to(ROOT)):path for path in SHIM.rglob("*") if path.is_file()}
    same(sorted(str(p.relative_to(SHIM)) for p in expected_shims.values()),
         ["asm/div64.h","linux/bitops.h","linux/compiler.h","linux/export.h","linux/log2.h",
          "linux/math.h","linux/math64.h","linux/minmax.h","linux/types.h","vdso/math64.h"],
         "Wrong shim names")
    same(len(host["host_shims"]),len(expected_shims),"Duplicate or missing shim record")
    same(sorted(row["local_path"] for row in host["host_shims"]),sorted(expected_shims),
         "Wrong shim inventory")
    for row in [host["host_wrapper"],*host["host_shims"]]:
        path=ROOT/row["local_path"];raw=path.read_bytes()
        same(len(raw),row["bytes"],"Host reference size changed")
        same(native.sha(raw),row["sha256"],"Host reference SHA changed")
        same(hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest(),
             row["git_blob"],"Host reference Git identity changed")
    files={"muladd_div_v1_locked/"+name:originals[name] for name in names}
    files["oracle.c"]=WRAPPER.read_bytes()
    for path in expected_shims.values():
        files["include/"+str(path.relative_to(SHIM))]=path.read_bytes()
    same(len(files),15,"Exactly fifteen explicit original/wrapper/shim inputs required")
    same(sorted(host["compile_input_layout"]),sorted(files),"Host compile layout differs")
    for name,row in host["compile_input_layout"].items():
        raw=files[name]
        same((ROOT/row["local_path"]).read_bytes().hex(),raw.hex(),"Compile layout bytes differ")
        same(len(raw),row["bytes"],"Compile layout size differs")
        same(native.sha(raw),row["sha256"],"Compile layout SHA differs")
        same(hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest(),
             row["git_blob"],"Compile layout Git identity differs")
    same(host["compile_requirements"],dict(
        dependency_manifest="-MD with an explicit -MF path",
        dependency_rule="Resolve the actual compiler dependency list and require exactly the 15 retained compile-input paths.",
        language="-std=gnu11",no_system_include_search="-nostdinc",
        original_headers_are_separate_translation_units=False,original_translation_units=1),
        "Original compiler dependency requirements changed")
    return files

def reference_argv(compiler,output):
    return [str(compiler),"-std=gnu11","-O2","-fno-builtin","-fno-strict-aliasing",
            "-fno-stack-protector","-fvisibility=hidden","-nostdinc","-nostdlib",
            "-shared","-fPIC","-Wl,--no-undefined","-Wl,-Bsymbolic",
            "-Wl,--build-id=none","-Wl,-z,noexecstack",
            "-MD","-MF",str(output/"oracle.d"),"-MT",DEPENDENCY_TARGET,
            "-I"+str(output/"include"),"-o",str(output/"linux-muladd-div.so"),
            str(output/"oracle.c")]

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
    same(resolved,expected,"Actual C dependency set differs from the fifteen retained inputs")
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

def bind_reference(library):
    for export,name in ORACLE_MAP.items():
        function=getattr(library,name)
        function.argtypes=[C.c_uint64]*ARITIES[export];function.restype=C.c_uint64
    getter=getattr(library,GETTER_EXPORT);getter.argtypes=[];getter.restype=C.c_uint64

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
    receipt=dict(schema="heptakernel.linux-muladd-div-host-oracle.v1",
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
    path=output/"linux-muladd-div.so";parsed=inspect_reference(path)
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



def invoke(events,counts,phase,index,entry,arguments,function):
    common=dict(phase=phase,index=index,entry=entry,arguments=list(arguments))
    events.write(encoded(dict(common,event="attempt"))+"\n");events.flush()
    result=int(function(*arguments))
    exact_u64(result,"Actual scalar return outside u64")
    events.write(encoded(dict(common,event="return",result=result))+"\n");events.flush()
    counts[phase]+=1
    return result

def call_triplet(loaded,oracle,c_address,c_text,events,counts,phase,index,
                 export,arguments,oracle_arguments=None):
    if oracle_arguments is None:oracle_arguments=arguments
    loaded.check();c_check(c_address,c_text)
    actual=invoke(events,counts,phase+"-HIA",index,export,arguments,loaded[export])
    actual_c=invoke(events,counts,phase+"-wrapper",index,ORACLE_MAP[export],oracle_arguments,
                    getattr(oracle,ORACLE_MAP[export]))
    # No other wrapper or native subject is called between this wrapper and its getter.
    observed=invoke(events,counts,phase+"-getter",index,GETTER_EXPORT,[],
                    getattr(oracle,GETTER_EXPORT))
    loaded.check();c_check(c_address,c_text)
    return actual,linux_observation(actual_c,observed)

def verify_event_pair(stream,phase,index,entry,arguments,result):
    common=dict(phase=phase,index=index,entry=entry,arguments=list(arguments))
    for event in (dict(common,event="attempt"),dict(common,event="return",result=result)):
        raw=stream.readline()
        native.require(bool(raw),"Missing actual call event")
        same(strict(raw),event,"Changed actual call event, full raw arguments or order")

def verify_triplet_events(events,phase,index,export,arguments,oracle_arguments,result,linux):
    verify_event_pair(events,phase+"-HIA",index,export,arguments,result)
    verify_event_pair(events,phase+"-wrapper",index,ORACLE_MAP[export],oracle_arguments,linux["result"])
    verify_event_pair(events,phase+"-getter",index,GETTER_EXPORT,[],linux["observations"])

def verify_build_reference(reference,exports,source):
    same(identity(reference["path"]),reference,"Build report identity changed")
    build=strict(Path(reference["path"]).read_bytes())
    same(build["source"],source,"Build source binding differs")
    same(build["exports"],exports,"Build exports differ")
    return build

def verify_control_observation(row,index,case):
    correct=model(case);wrong=case["wrong_result"];public=public_case(case,True)
    native.require(wrong!=correct and catalog.original_entries(case["export"],case["arguments"])==1,
                   "Incorrect variant has no admitted distinguishing witness")
    same(row,dict(index=index,variant=case["variant"],**public,model=correct,result=wrong,
                  linux=wanted_linux(correct,case),discrepancy_detected=True),
         "Incorrect implementation, independent model, original C or distinguishing result differs")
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
        public=public_case(case,True);arguments=public["arguments"]
        actual,linux=call_triplet(loaded,reference,c_address,c_text,events,counts,
                                 "incorrect",index,public["export"],arguments)
        row=dict(index=index,variant=variant,**public,model=model(case),result=actual,
                 linux=linux,discrepancy_detected=actual!=linux["result"])
        observation=directory/"observation.json";saved(observation,row)
        verify_control_observation(row,index,case)
        finish_load(loaded,record,directory,"hia")
        result.append(dict(variant=variant,source=identity(source),
                           build=identity(directory/"build/report.json"),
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


def ordinary_summary(rows):
    families=Counter();by_export=Counter();categories=Counter();accepted=refused=entries=warnings=0
    for row in rows:
        families[row["family"]]+=1;by_export[row["export"]]+=1
        category=catalog.classification(row["export"],row["arguments"]);categories[category]+=1
        if catalog.original_entries(row["export"],row["arguments"]):accepted+=1
        else:refused+=1
        entries+=row["linux"]["original_entries"];warnings+=row["linux"]["warning_requests"]
    return dict(calls=len(rows),accepted=accepted,refused=refused,
                families=dict(families),by_export=dict(by_export),classifications=dict(categories),
                original_entries=entries,warning_requests=warnings)

def verify_ordinary_records(stream,events):
    rows=[];seen_ids=set();seen_arguments=set()
    for index,case in enumerate(catalog.cases()):
        line=stream.readline();native.require(bool(line),"Missing ordinary observation")
        row=strict(line);verify_observation(row,index,case)
        native.require(case["id"] not in seen_ids,"Duplicate case ID");seen_ids.add(case["id"])
        key=(case["export"],tuple(case["arguments"]))
        native.require(key not in seen_arguments,"Duplicate raw ordinary tuple");seen_arguments.add(key)
        public=public_case(case)
        verify_triplet_events(events,"ordinary",index,public["export"],public["arguments"],
                              public["arguments"],row["result"],row["linux"])
        rows.append(row)
    same(stream.read(),"","Trailing ordinary observations")
    summary=ordinary_summary(rows)
    same(summary["calls"],9813,"Incomplete fixed ordinary schedule")
    same(summary["by_export"],{ADD:5371,DIVIDE:2220,ROUNDUP:2222},"Wrong ordinary export schedule")
    same((summary["accepted"],summary["refused"]),(9325,488),"Wrong admitted/refused schedule")
    same(summary["classifications"]["accepted-exact-max"],330,"Wrong admitted exact maximum schedule")
    same(summary["classifications"]["accepted-saturated-max"],2154,"Wrong admitted saturation schedule")
    same(summary["original_entries"],9325,"Wrong admitted original entry count")
    same(summary["warning_requests"],0,"Unexpected warning observation")
    return summary



def counts_summary(ordinary,control_rows):
    same(len(control_rows),3,"Incomplete incorrect implementation observations")
    subject=ordinary["calls"];total=subject+len(control_rows)
    original_entries=ordinary["original_entries"]+sum(row["linux"]["original_entries"] for row in control_rows)
    warnings=ordinary["warning_requests"]+sum(row["linux"]["warning_requests"] for row in control_rows)
    phases={phase+"-"+kind:count for phase,count in
            (("ordinary",ordinary["calls"]),("incorrect",len(control_rows)))
            for kind in ("HIA","wrapper","getter")}
    return dict(ordinary_calls=ordinary["calls"],subject_calls=subject,total_hia_calls=total,
                protected_calls=0,incorrect_variant_calls=len(control_rows),
                linux_wrapper_calls=total,linux_getter_calls=total,
                linux_original_algorithm_entries=original_entries,linux_warning_requests=warnings,
                ordinary_summary=ordinary,actual_native_entry_calls=3*total,
                actual_call_events=6*total,phase_counts=phases)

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

def verify_report(report):
    same(report["schema"],SCHEMA,"Wrong schema");same(report["status"],"PASS","Incomplete run")
    same(report["scope"],SCOPE,"Scope changed")
    same(report["literal_checks"],literal_checks(),"Literal checks changed")
    same(report["independent_properties"],properties(),"Independent model properties changed")
    abi=contract();output=Path(report["output"])
    same(abi["exports"],abi_exports(),"Wrong scalar ABI")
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
            public=public_case(case,True)
            verify_triplet_events(events,"incorrect",index,public["export"],public["arguments"],
                                  public["arguments"],row["result"],row["linux"])
        same(events.read(),"","Trailing actual call events")
    summary=counts_summary(ordinary,observations)
    for name,value in summary.items():same(report[name],value,"Changed count/observation summary "+name)
    same(report["phase_counts_observed"],summary["phase_counts"],"Actual phase counts changed")
    same(report["correct_build_reused"],True,"The uniquely qualified correct build must be reused")
    same(report["artifacts"],artifacts(output),"Artifact inventory changed")
    return dict(status="PASS",saved_ordinary_calls=ordinary["calls"],saved_protected_calls=0,
                saved_incorrect_calls=3,saved_total_hia_calls=summary["total_hia_calls"],
                saved_linux_wrapper_calls=summary["linux_wrapper_calls"],
                saved_linux_getter_calls=summary["linux_getter_calls"],
                saved_original_algorithm_entries=summary["linux_original_algorithm_entries"],
                saved_warning_requests=summary["linux_warning_requests"],
                saved_actual_native_entry_calls=summary["actual_native_entry_calls"],
                saved_actual_call_events=summary["actual_call_events"],saved_by_export=ordinary["by_export"],
                saved_classifications=ordinary["classifications"],
                static_builds_recomputed=4,static_export_paths_recomputed=12,
                original_C_dependency_files=15,new_subject_calls=0,new_linux_wrapper_calls=0,
                new_linux_getter_calls=0,new_compiler_calls=0,new_library_loads=0)

def campaign(args):
    output=args.output.resolve();output.mkdir(parents=True,exist_ok=False);counts=Counter()
    report=dict(schema=SCHEMA,status="FAIL",output=str(output),scope=SCOPE,
                python=identity(sys.executable),correct_build_reused=True)
    try:
        abi=contract();same(abi["exports"],abi_exports(),"Wrong scalar ABI")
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
                public=public_case(case);arguments=public["arguments"]
                actual,linux=call_triplet(loaded,oracle,c_address,c_text,events,counts,"ordinary",
                                         index,public["export"],arguments)
                row=dict(index=index,**public,model=model(case),result=actual,linux=linux)
                stream.write(encoded(row)+"\n");stream.flush()
                verify_observation(row,index,case);ordinary_rows.append(row)
            report["controls"]=controls(output,args,abi["exports"],oracle,c_address,c_text,events,counts)
        control_rows=[strict(Path(row["observation"]["path"]).read_bytes()) for row in report["controls"]]
        summary=counts_summary(ordinary_summary(ordinary_rows),control_rows)
        same(dict(counts),summary["phase_counts"],"Actual call count differs from recorded observations")
        report.update(summary,journal=identity(journal),call_events=identity(event_path),
                      phase_counts_observed=dict(counts))
        finish_load(loaded,subject_load,output,"loaded-subject");report["loaded_subject"]=subject_load
        c_check(c_address,c_text)
        c_after=output/"loaded-linux.after.text";c_after.write_bytes(C.string_at(c_address,len(c_text)))
        report["loaded_linux"]=dict(library=reference["library"],load_address=c_address,
                                   before=identity(c_before),after=identity(c_after))
        same(report["inputs"],inputs(),"Inputs changed during qualification")
        report["artifacts"]=artifacts(output);report["status"]="PASS";answer=verify_report(report)
    except BaseException as error:
        report.update(status="FAIL",error=repr(error),phase_counts_observed=dict(counts),
                      artifacts=artifacts(output));raise
    finally:saved(output/"report.json",report)
    print(encoded(answer))

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--core-compiler",type=Path,required=True)
    parser.add_argument("--disjoint-compiler-dir",type=Path,required=True)
    parser.add_argument("--build-report",type=Path,required=True)
    parser.add_argument("--output",type=Path,required=True)
    campaign(parser.parse_args())
if __name__=="__main__":main()
