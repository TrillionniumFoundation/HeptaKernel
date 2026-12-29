#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify ordinary mutable-view rational approximation against fixed Linux C."""
from __future__ import annotations
import argparse, ast
from collections import Counter
import ctypes as C
import gzip, hashlib, json, mmap, struct
from pathlib import Path
import shutil, subprocess, sys
if sys.flags.optimize or not __debug__:raise SystemExit("Assertions are required")
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tests"),str(ROOT/"tools")]
import author_linux_rational_v1 as author
import linux_rational_v1_cases as catalog
import hia_primitives_native as native
import hia_link_views_support as views
SCHEMA="heptakernel.linux-rational-native.v1"
LOCK=ROOT/"compatibility/native-linux-rational-v1-linux-source-lock.json"
HOST_LOCK=ROOT/"compatibility/native-linux-rational-v1-host-reference-lock.json"
REF=ROOT/"tests/linux_reference/rational_v1_locked"
SHIM=ROOT/"tests/linux_reference/rational_v1_shim"
WRAPPER=ROOT/"tests/linux_reference/rational_v1.c"
LINUX_COMMIT="7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
EXPORT="native_linux_rational_best_approximation64_v1"
WRAPPER_EXPORT="reference_linux_rational_best_approximation64_v1"
GETTER_EXPORT="reference_linux_rational_original_calls_v1"
ORACLE_NAMES=(WRAPPER_EXPORT,GETTER_EXPORT)
VARIANTS=("omit-first-semiconvergent","tie-ge","ignore-denominator-cap")
MASK64=(1<<64)-1
MAX_LENGTH=(1<<63)-1
BAD_SHAPE=(1<<64)-256
SCOPE=dict(guest_calls=0,default_runtime_adopted=False,physical_memory_operations=False,
           original_C_userspace_only=True,scalar_arguments_full_u64=True,
           complete_actual_resident_roots=True,accepted_views_completely_allocated=True,
           accepted_INT64_MAX_runtime_allocation=False,
           high_length_refusals_are_raw_ABI_negative_controls=True,
           protected_inaccessible_pointers_are_raw_ABI_negatives=True,
           wrapper_getter_serial_pairing=True,counter_is_not_a_concurrency_guarantee=True,
           original_counter_scope="Wrapper clears a volatile counter before shape admission and increments immediately before its sole unchanged-original call; a separately counted getter observes that value.",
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
    borrowed=abi["borrowed_divider"]["source"];raw=(ROOT/borrowed["path"]).read_bytes()
    same(len(raw),borrowed["bytes"],"Borrowed complete source length changed")
    same(native.sha(raw),borrowed["sha256"],"Borrowed complete source SHA changed")
    same(hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest(),
         borrowed["git_blob"],"Borrowed complete source Git identity changed")
    native.require(raw.count(author.DIVIDER_ORIGINAL.encode("ascii"))==1,
                   "Original divider bytes are not in the retained original source")
    return abi

def inputs():
    paths={Path(__file__).resolve(),Path(author.__file__).resolve(),Path(catalog.__file__).resolve(),
           Path(native.__file__).resolve(),author.SOURCE,author.ABI,LOCK,HOST_LOCK,WRAPPER,
           ROOT/"tests/replay_linux_rational_v1.py",ROOT/"tools/linux_rational_v1.mk"}
    paths.update(REF.rglob("*"));paths.update(SHIM.rglob("*"))
    paths.update((ROOT/"compatibility").glob("hia*-lock.json"))
    paths.add(ROOT/"compatibility/disk-init-boot-stack-abi.json")
    paths.add(ROOT/"src/hia_view_prelink.hepta")
    paths.add(ROOT/"src/linux_lcm_v1.hepta")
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

def reference_files():
    lock=strict(LOCK.read_bytes());host=strict(HOST_LOCK.read_bytes())
    same(lock,author.source_lock(),"Original source lock differs from deterministic author")
    for value in (lock,host):
        same(value["commit"],LINUX_COMMIT,"Wrong Linux commit")
        same(value["repository"],"gregkh/linux","Wrong Linux repository")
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
    same(native.sha(originals["lib/math/rational.c"]),catalog.SOURCE_SHA256,
         "Catalog does not bind the original C")
    same(host["source_lock"],dict(local_path=str(LOCK.relative_to(ROOT)),
                                 bytes=LOCK.stat().st_size,sha256=native.sha(LOCK.read_bytes())),
         "Host/source lock binding differs")
    same(host["compiled_originals"],["lib/math/rational.c"],"Wrong original translation units")
    same(host["compiled_original_headers"],["include/linux/rational.h"],"Wrong compiled original headers")
    for key,name in (("included_original","lib/math/rational.c"),
                     ("included_original_header","include/linux/rational.h")):
        same(host[key],next(row for row in lock["files"] if row["upstream_path"]==name),
             "Included original differs from source lock")
    for key,value in dict(CHAR_BIT=8,unsigned_long_bits=64,unsigned_int_bits=32,u64_bits=64).items():
        same(host["host_environment"][key],value,"Wrong C host width: "+key)
    same(host["host_wrapper"]["local_path"],str(WRAPPER.relative_to(ROOT)),"Wrong C wrapper")
    same(host["host_wrapper"]["exports"],list(ORACLE_NAMES),"Wrong C exports")
    same(host["shim_include_directory"],str(SHIM.relative_to(ROOT)),"Wrong shim directory")
    expected_shims={str(path.relative_to(ROOT)):path for path in SHIM.rglob("*") if path.is_file()}
    same(sorted(str(p.relative_to(SHIM)) for p in expected_shims.values()),
         ["linux/compiler.h","linux/export.h","linux/limits.h","linux/minmax.h",
          "linux/module.h","linux/rational.h"],"Wrong shim names")
    same(len(host["host_shims"]),len(expected_shims),"Duplicate or missing shim record")
    same(sorted(row["local_path"] for row in host["host_shims"]),sorted(expected_shims),
         "Wrong shim inventory")
    for row in [host["host_wrapper"],*host["host_shims"]]:
        path=ROOT/row["local_path"];raw=path.read_bytes()
        same(len(raw),row["bytes"],"Host reference size changed")
        same(native.sha(raw),row["sha256"],"Host reference SHA changed")
    files={"rational_v1_locked/"+name:originals[name]
           for name in ("lib/math/rational.c","include/linux/rational.h")}
    files["oracle.c"]=WRAPPER.read_bytes()
    for path in expected_shims.values():
        files["include/"+str(path.relative_to(SHIM))]=path.read_bytes()
    return files

def reference_argv(compiler,output):
    return [str(compiler),"-std=gnu11","-O2","-fno-builtin","-fno-strict-aliasing",
            "-fno-stack-protector","-nostdlib","-shared","-fPIC","-Wl,--no-undefined",
            "-Wl,-Bsymbolic","-Wl,--build-id=none","-Wl,-z,noexecstack",
            "-I"+str(output/"include"),"-o",str(output/"linux-rational.so"),
            str(output/"oracle.c")]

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
    function=getattr(library,WRAPPER_EXPORT)
    function.argtypes=[C.c_void_p,*([C.c_uint64]*5)];function.restype=C.c_uint64
    getter=getattr(library,GETTER_EXPORT);getter.argtypes=[];getter.restype=C.c_uint64

def c_check(address,original):
    same(C.string_at(address,len(original)).hex(),original.hex(),"Actual loaded C text changed")

def load_existing_reference(receipt):
    verify_reference(receipt);parsed=inspect_reference(receipt["library"]["path"])
    loaded=C.CDLL(receipt["library"]["path"]);bind_reference(loaded)
    section=parsed["sections"][".text"]
    first=C.cast(getattr(loaded,WRAPPER_EXPORT),C.c_void_p).value
    address=first-parsed["symbols"][WRAPPER_EXPORT]["value"]+section["address"]
    raw=C.string_at(address,len(section["data"]))
    same(raw.hex(),section["data"].hex(),"Loaded C text differs")
    return loaded,address,raw

def linux_reference(output):
    output.mkdir(exist_ok=False);files=reference_files()
    for name,raw in files.items():
        path=output/name;path.parent.mkdir(parents=True,exist_ok=True)
        with path.open("xb") as stream:stream.write(raw)
    cc=shutil.which("cc");native.require(cc is not None,"Host C compiler required")
    cc=Path(cc).resolve();argv=reference_argv(cc,output)
    process=subprocess.run(argv,capture_output=True,timeout=90)
    (output/"compile.stdout").write_bytes(process.stdout)
    (output/"compile.stderr").write_bytes(process.stderr)
    receipt=dict(schema="heptakernel.linux-rational-host-oracle.v1",
                 status="COMPILED" if process.returncode==0 and not process.stdout and not process.stderr else "FAIL",
                 output=str(output),upstream_commit=LINUX_COMMIT,argv=argv,
                 exit_code=process.returncode,compiler=identity(cc),
                 files={name:identity(output/name) for name in files},
                 stdout=identity(output/"compile.stdout"),stderr=identity(output/"compile.stderr"))
    saved(output/"compile-receipt.json",receipt)
    native.require(process.returncode==0 and not process.stdout and not process.stderr,
                   "Original Linux compilation failed")
    path=output/"linux-rational.so";parsed=inspect_reference(path)
    loaded=C.CDLL(str(path));bind_reference(loaded)
    section=parsed["sections"][".text"]
    first=C.cast(getattr(loaded,WRAPPER_EXPORT),C.c_void_p).value
    address=first-parsed["symbols"][WRAPPER_EXPORT]["value"]+section["address"]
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
    same(receipt["exit_code"],0,"Failed C compilation")
    native.require(not Path(receipt["stdout"]["path"]).read_bytes() and
                   not Path(receipt["stderr"]["path"]).read_bytes(),"C compile stream changed")
    files=reference_files()
    same(receipt["files"],{name:identity(output/name) for name in files},"Changed compile input set")
    for name,raw in files.items():same((output/name).read_bytes().hex(),raw.hex(),"Changed C input "+name)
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

CASE_KEYS=("id","family","n","d","max_n","max_d")
LENGTHS=(16,17,23,24,31,32)

def word(value,label):
    native.require(type(value) is int and 0<=value<=MASK64,"Invalid raw u64 "+label)
    return value

def public_case(case,control=False):
    same(sorted(case),sorted((*CASE_KEYS,"variant","wrong_result") if control else CASE_KEYS),
         "Unexpected catalog fields")
    native.require(type(case["id"]) is str and bool(case["id"]) and
                   type(case["family"]) is str and bool(case["family"]),"Invalid case label")
    for name in CASE_KEYS[2:]:word(case[name],name)
    if control:
        native.require(case["variant"] in VARIANTS,"Wrong incorrect variant")
        same(len(case["wrong_result"]),2,"Wrong incorrect pair arity")
        for value in case["wrong_result"]:word(value,"incorrect result")
    return {key:case[key] for key in CASE_KEYS}

def specification(case,kind,index,alignment,offset,length,*,allocation=None,step=0,resident=None):
    public=public_case(case)
    if resident is None:resident=offset+(length if 16<=length<=MAX_LENGTH else 16)+9
    return dict(case=public,kind=kind,length=length,alignment=alignment,offset=offset,
                resident_bytes=resident,allocation=allocation or kind+"/"+str(index),
                allocation_step=step,
                view_contract="raw-ABI-no-access-shape-negative" if length>MAX_LENGTH else "owned-resident")

def ordinary_schedule():
    result=[];seen=set()
    for index,case in enumerate(catalog.cases()):
        public_case(case)
        key=tuple(case[k] for k in CASE_KEYS[2:])
        native.require(key not in seen,"Repeated numeric tuple");seen.add(key)
        result.append(specification(case,"numeric",index,index%8,(index//8)%8,
                                    LENGTHS[index%len(LENGTHS)]))
    witnesses=[public_case(case,True) for case in catalog.controls()]
    for number,case in enumerate(witnesses):
        for alignment in range(8):
            for offset in range(8):
                index=number*64+alignment*8+offset
                value=dict(case,id="geometry/"+str(index),family="selected-geometry")
                result.append(specification(value,"geometry",index,alignment,offset,
                                            LENGTHS[index%len(LENGTHS)]))
    for length in range(16):
        for alignment in range(8):
            index=length*8+alignment
            case=dict(witnesses[length%3],id="short-shape/"+str(index),family="owned-short-shape")
            result.append(specification(case,"short-shape",index,alignment,(alignment+length)%8,length))
    for number,length in enumerate((1<<63,(1<<63)+1,MASK64)):
        for alignment in range(8):
            index=number*8+alignment
            case=dict(witnesses[number],id="raw-high-shape/"+str(index),family="raw-high-shape")
            result.append(specification(case,"raw-high-shape",index,alignment,alignment,length))
    for step,length in enumerate((32,15,24,(1<<63)+1)):
        case=dict(witnesses[step%3],id="recovery/"+str(step),family="same-allocation-recovery")
        result.append(specification(case,"recovery",step,5,3,length,
                                    allocation="retained-recovery-pair",step=step,resident=44))
    ids=[row["case"]["id"] for row in result]
    same(len(ids),len(set(ids)),"Duplicate invocation label")
    return result

def model(spec):
    length=word(spec["length"],"length")
    admitted=16<=length<=MAX_LENGTH
    pair=list(catalog.expected(*(spec["case"][k] for k in CASE_KEYS[2:]))) if admitted else None
    return dict(admitted=admitted,status=0 if admitted else BAD_SHAPE,pair=pair)

def initial_root(spec):
    native.require(type(spec["alignment"]) is int and 0<=spec["alignment"]<8,"Bad alignment")
    native.require(type(spec["offset"]) is int and 0<=spec["offset"]<8,"Bad prefix offset")
    size=spec["resident_bytes"]
    native.require(type(size) is int and 16+spec["offset"]<=size<4096,"Invalid finite backing")
    if model(spec)["admitted"]:
        native.require(spec["offset"]+spec["length"]<=size,"Accepted view is not fully resident")
    salt=hashlib.sha256(encoded(spec["case"]).encode()).digest()
    payload=bytearray(salt[i%len(salt)] for i in range(size))
    pair=catalog.expected(*(spec["case"][k] for k in CASE_KEYS[2:]))
    poison=bytes(value^255 for value in struct.pack("<QQ",*pair))
    payload[spec["offset"]:spec["offset"]+16]=poison
    return b"\xa5"*(32+spec["alignment"])+bytes(payload)+b"\x5a"*32

def resulting_root(before,spec,pair):
    raw=bytearray(before)
    if pair is not None:
        at=32+spec["alignment"]+spec["offset"]
        raw[at:at+16]=struct.pack("<QQ",*pair)
    return bytes(raw)

class Buffer:
    def __init__(self,spec):
        raw=initial_root(spec)
        self.owner=(C.c_ubyte*len(raw)).from_buffer_copy(raw)
        self.address=C.addressof(self.owner)+32+spec["alignment"]
        same(self.address%8,spec["alignment"],"Actual backing-root alignment differs")
    def complete(self):return bytes(self.owner)

def arguments(spec,address):
    return [address,spec["length"],*(spec["case"][k] for k in CASE_KEYS[2:])]

def memory_record(owner,spec,before,after,result):
    address=owner.address;view_address=address+spec["offset"]
    pair=list(struct.unpack_from("<QQ",after,32+spec["alignment"]+spec["offset"])) if model(spec)["admitted"] else None
    return dict(result=result,pair=pair,root_address=address,view_address=view_address,
                root_alignment=address%8,view_alignment=view_address%8,
                before_hex=before.hex(),after_hex=after.hex())

def checked_address(row,spec):
    root=word(row["root_address"],"actual root address")
    view=word(row["view_address"],"actual view address")
    native.require(0<root and root+spec["resident_bytes"]<=MASK64,"Invalid actual root address")
    same(view,root+spec["offset"],"Actual view/root offset differs")
    same(row["root_alignment"],root%8,"Actual root alignment differs")
    same(row["view_alignment"],view%8,"Actual view alignment differs")
    same(root%8,spec["alignment"],"Scheduled physical alignment differs")
    return root

def expected_memory(row,spec,before,pair,status,entries=None):
    checked_address(row,spec)
    expected=dict(result=status,pair=pair,root_address=row["root_address"],
                  view_address=row["view_address"],root_alignment=spec["alignment"],
                  view_alignment=(spec["alignment"]+spec["offset"])%8,
                  before_hex=before.hex(),after_hex=resulting_root(before,spec,pair).hex())
    if entries is not None:expected["original_entries"]=entries
    same(row,expected,"Actual return/full-root/guard observation differs")
    return bytes.fromhex(row["after_hex"])

def invoke(events,counts,phase,index,entry,arguments,function):
    common=dict(phase=phase,index=index,entry=entry,arguments=list(arguments))
    events.write(encoded(dict(common,event="attempt"))+"\n");events.flush()
    result=int(function(*arguments))
    native.require(0<=result<=MASK64,"Actual scalar return outside u64")
    events.write(encoded(dict(common,event="return",result=result))+"\n");events.flush()
    counts[phase]+=1
    return result
def verify_event_pair(stream,phase,index,entry,arguments,result):
    common=dict(phase=phase,index=index,entry=entry,arguments=list(arguments))
    for event in (dict(common,event="attempt"),dict(common,event="return",result=result)):
        raw=stream.readline()
        native.require(bool(raw),"Missing actual call event")
        same(strict(raw),event,"Changed actual call event, full-width arguments or order")

def verify_build_reference(reference,exports,source):
    same(identity(reference["path"]),reference,"Build report identity changed")
    build=strict(Path(reference["path"]).read_bytes())
    same(build["source"],source,"Build source binding differs")
    same(build["exports"],exports,"Build exports differ")
    return build
def verify_observation(row,index,spec,before):
    expected=model(spec)
    same(row["index"],index,"Changed invocation index")
    same(row["specification"],spec,"Changed schedule/input/geometry")
    same(row["model"],expected,"Changed model")
    native.require(row["subject"]["root_address"]!=row["linux"]["root_address"],
                   "HIA and C must use separate actual owners")
    subject=expected_memory(row["subject"],spec,before,expected["pair"],expected["status"])
    expected_memory(row["linux"],spec,before,expected["pair"],expected["status"],int(expected["admitted"]))
    same(sorted(row),["index","linux","model","specification","subject"],"Unexpected observation fields")
    return subject

def verify_row_events(events,phase,index,spec,row):
    verify_event_pair(events,phase+"-HIA",index,EXPORT,
                      arguments(spec,row["subject"]["view_address"]),row["subject"]["result"])
    verify_event_pair(events,phase+"-wrapper",index,WRAPPER_EXPORT,
                      arguments(spec,row["linux"]["view_address"]),row["linux"]["result"])
    verify_event_pair(events,phase+"-getter",index,GETTER_EXPORT,[],row["linux"]["original_entries"])

def observe_pair(loaded,reference,c_address,c_text,spec,index,owners,events,counts,phase):
    hia_owner,c_owner=owners
    before=hia_owner.complete();c_before=c_owner.complete()
    loaded.check();c_check(c_address,c_text)
    actual=invoke(events,counts,phase+"-HIA",index,EXPORT,
                  arguments(spec,hia_owner.address+spec["offset"]),loaded[EXPORT])
    after=hia_owner.complete()
    actual_c=invoke(events,counts,phase+"-wrapper",index,WRAPPER_EXPORT,
                    arguments(spec,c_owner.address+spec["offset"]),getattr(reference,WRAPPER_EXPORT))
    entries=invoke(events,counts,phase+"-getter",index,GETTER_EXPORT,[],
                   getattr(reference,GETTER_EXPORT))
    c_after=c_owner.complete()
    loaded.check();c_check(c_address,c_text)
    return dict(index=index,specification=spec,model=model(spec),
                subject=memory_record(hia_owner,spec,before,after,actual),
                linux=dict(memory_record(c_owner,spec,c_before,c_after,actual_c),original_entries=entries))

def verify_ordinary_records(stream,events):
    categories=Counter();families=Counter();states={};addresses={};entries=compared=0
    schedule=ordinary_schedule()
    for index,spec in enumerate(schedule):
        raw=stream.readline();native.require(bool(raw),"Missing actual observation")
        row=strict(raw);key=spec["allocation"]
        if spec["allocation_step"]==0:
            native.require(key not in states,"Repeated live allocation key")
            before=initial_root(spec)
        else:
            native.require(key in states,"Missing prior same-allocation observation")
            before=states[key]
            same([row[role]["root_address"] for role in ("subject","linux")],
                 addresses[key],"Same allocation addresses changed")
        states[key]=verify_observation(row,index,spec,before)
        addresses[key]=[row[role]["root_address"] for role in ("subject","linux")]
        verify_row_events(events,"ordinary",index,spec,row)
        categories[spec["kind"]]+=1;families[spec["case"]["family"]]+=1
        entries+=row["linux"]["original_entries"];compared+=len(before)*4
    same(stream.read(),"","Trailing observation")
    return dict(calls=len(schedule),categories=dict(categories),families=dict(families),
                original_entries=entries,root_and_guard_bytes_compared=compared)

def control_spec(case,index):
    public=public_case(case,True)
    return specification(public,"incorrect",index,(index*3)%8,index,24)

def verify_control_observation(row,index,case):
    spec=control_spec(case,index);expected=model(spec);before=initial_root(spec)
    same(row["index"],index,"Incorrect-case index changed")
    same(row["specification"],spec,"Incorrect witness/geometry changed")
    same(row["model"],expected,"Incorrect witness model changed")
    same(row["variant"],case["variant"],"Incorrect implementation label changed")
    native.require(case["wrong_result"]!=expected["pair"],"Nondistinguishing incorrect witness")
    native.require(row["subject"]["root_address"]!=row["linux"]["root_address"],"Aliased oracle owner")
    expected_memory(row["subject"],spec,before,case["wrong_result"],0)
    expected_memory(row["linux"],spec,before,expected["pair"],0,1)
    same(row["discrepancy_detected"],True,"Incorrect implementation was not detected")
    same(sorted(row),["discrepancy_detected","index","linux","model","specification","subject","variant"],
         "Unexpected incorrect observation fields")

def controls(output,args,exports,reference,c_address,c_text,events,counts):
    cases=list(catalog.controls());same([c["variant"] for c in cases],list(VARIANTS),"Wrong variants")
    result=[]
    for index,case in enumerate(cases):
        variant=case["variant"];directory=output/"controls"/variant
        directory.mkdir(parents=True,exist_ok=False)
        source=directory/"incorrect.hepta";source.write_bytes(author.generate(variant))
        build=native.build(directory/"build",source,exports,args.core_compiler,args.disjoint_compiler_dir)
        loaded=native.Loaded(build);record=load_record(loaded,directory,"hia")
        spec=control_spec(case,index);owners=(Buffer(spec),Buffer(spec))
        row=observe_pair(loaded,reference,c_address,c_text,spec,index,owners,events,counts,"incorrect")
        row.update(variant=variant,discrepancy_detected=(
            row["subject"]["result"]!=row["linux"]["result"] or
            row["subject"]["after_hex"]!=row["linux"]["after_hex"]))
        observation=directory/"observation.json";saved(observation,row)
        verify_control_observation(row,index,case);finish_load(loaded,record,directory,"hia")
        result.append(dict(variant=variant,source=identity(source),
                           build=identity(directory/"build/report.json"),loaded=record,
                           observation=identity(observation)))
    return result

def verify_controls(rows,exports,events):
    cases=list(catalog.controls())
    same(len(rows),3,"Incorrect implementation count differs")
    same([c["variant"] for c in cases],list(VARIANTS),"Incorrect schedule differs")
    for index,(row,case) in enumerate(zip(rows,cases,strict=True)):
        same(row["variant"],case["variant"],"Incorrect build order differs")
        for key in ("source","build","observation"):
            same(identity(row[key]["path"]),row[key],"Changed incorrect implementation artifact")
        same(Path(row["source"]["path"]).read_bytes().hex(),
             author.generate(case["variant"]).hex(),"Incorrect source differs from author")
        build=verify_build_reference(row["build"],exports,row["source"])
        native.verify_build(build);verify_load(row["loaded"],build)
        observed=strict(Path(row["observation"]["path"]).read_bytes())
        verify_control_observation(observed,index,case)
        verify_row_events(events,"incorrect",index,control_spec(case,index),observed)

def protected_schedule():
    witnesses=[public_case(case,True) for case in catalog.controls()];rows=[]
    def add(kind,length,offset,index):
        case=dict(witnesses[index%3],id=kind+"/"+str(index),family=kind)
        rows.append(dict(case=case,kind=kind,length=length,logical_offset=offset,
                         accessible_bytes=4096,
                         view_contract="owned-resident" if 16<=length<=MAX_LENGTH
                         else "raw-ABI-inaccessible-shape-negative"))
    for length in range(16):add("protected-short",length,4096+length%8,length)
    for number,length in enumerate((1<<63,(1<<63)+1,MASK64)):
        for alignment in range(8):add("protected-high",length,4096+alignment,number*8+alignment)
    for length in range(16,24):add("protected-tail",length,4096-length,length-16)
    add("protected-head",16,0,0)
    return rows

def initial_mapping(spec):
    size=spec["accessible_bytes"];same(size,4096,"Wrong protected page size")
    salt=hashlib.sha256(encoded(spec["case"]).encode()).digest()
    raw=bytearray(salt[i%32] for i in range(size))
    if model(spec)["admitted"]:
        at=spec["logical_offset"]
        native.require(0<=at and at+spec["length"]<=size,"Accepted protected view is not fully resident")
        poison=bytes(value^255 for value in struct.pack("<QQ",*model(spec)["pair"]))
        raw[at:at+16]=poison
    else:
        native.require(size<=spec["logical_offset"]<size+4096,
                       "Refused protected pointer must be within inaccessible suffix")
    return bytes(raw)

class Protected:
    def __init__(self,spec):
        self.mapping=mmap.mmap(-1,12288,prot=mmap.PROT_READ|mmap.PROT_WRITE)
        self.mapping[:]=b"\xa5"*12288
        self.mapping[4096:8192]=initial_mapping(spec)
        self.base=C.addressof(C.c_ubyte.from_buffer(self.mapping))
        same(self.base%4096,0,"Protected mmap base is not page aligned")
        self.accessible=self.base+4096;self.address=self.accessible+spec["logical_offset"]
        self.system=C.CDLL(None,use_errno=True)
        self.system.mprotect.argtypes=[C.c_void_p,C.c_size_t,C.c_int]
        self.system.mprotect.restype=C.c_int
        self.protection_returns=[self.system.mprotect(self.base,4096,0),
                                 self.system.mprotect(self.base+8192,4096,0)]
        same(self.protection_returns,[0,0],"Could not establish both PROT_NONE boundaries")
    def complete(self):return bytes(self.mapping[4096:8192])
    def close(self):
        same(self.system.mprotect(self.base,12288,mmap.PROT_READ|mmap.PROT_WRITE),0,
             "Could not release protected mapping")
        self.mapping.close()

def mapping_record(owner,spec,before,after,result):
    pair=list(struct.unpack_from("<QQ",after,spec["logical_offset"])) if model(spec)["admitted"] else None
    return dict(result=result,pair=pair,base_address=owner.base,accessible_address=owner.accessible,
                view_address=owner.address,view_alignment=owner.address%8,
                protection_returns=list(owner.protection_returns),
                before_hex=before.hex(),after_hex=after.hex())

def expected_mapping(row,spec,entries=None):
    expected=model(spec);before=initial_mapping(spec);after=bytearray(before)
    if expected["admitted"]:
        at=spec["logical_offset"];after[at:at+16]=struct.pack("<QQ",*expected["pair"])
    base=word(row["base_address"],"protected base")
    native.require(base>0 and base%4096==0 and base+12288<=MASK64,"Invalid protected mapping address")
    value=dict(result=expected["status"],pair=expected["pair"],base_address=base,
               accessible_address=base+4096,view_address=base+4096+spec["logical_offset"],
               view_alignment=spec["logical_offset"]%8,protection_returns=[0,0],
               before_hex=before.hex(),after_hex=bytes(after).hex())
    if entries is not None:value["original_entries"]=entries
    same(row,value,"Protected actual return/full accessible page/boundary differs")

def verify_protected_row(row,index,spec):
    same(row["index"],index,"Changed protected index")
    same(row["specification"],spec,"Changed protected specification")
    same(row["model"],model(spec),"Changed protected model")
    native.require(abs(row["subject"]["base_address"]-row["linux"]["base_address"])>=12288,
                   "HIA and C protected mappings overlap")
    expected_mapping(row["subject"],spec)
    expected_mapping(row["linux"],spec,int(model(spec)["admitted"]))
    same(sorted(row),["index","linux","model","specification","subject"],"Unexpected protected fields")

def protected_worker(build_path,reference_path,trace):
    same(mmap.PAGESIZE,4096,"This saved profile requires 4096-byte pages")
    build=strict(build_path.read_bytes());loaded=native.Loaded(build)
    load=load_record(loaded,trace.parent,"protected-subject")
    reference=strict(reference_path.read_bytes());oracle,c_address,c_text=load_existing_reference(reference)
    before_text=trace.with_name("protected-linux.before.text");before_text.write_bytes(c_text)
    event_path=trace.with_name("protected-events.jsonl.gz")
    counts=Counter();categories=Counter();entries=0
    with gzip.open(trace,"xt",encoding="utf-8") as stream, \
         gzip.open(event_path,"xt",encoding="utf-8") as events:
        for index,spec in enumerate(protected_schedule()):
            hia=Protected(spec);linux=Protected(spec)
            try:
                before=hia.complete();c_before=linux.complete()
                loaded.check();c_check(c_address,c_text)
                status=invoke(events,counts,"protected-HIA",index,EXPORT,
                              arguments(spec,hia.address),loaded[EXPORT])
                after=hia.complete()
                c_status=invoke(events,counts,"protected-wrapper",index,WRAPPER_EXPORT,
                                arguments(spec,linux.address),getattr(oracle,WRAPPER_EXPORT))
                c_entries=invoke(events,counts,"protected-getter",index,GETTER_EXPORT,[],
                                 getattr(oracle,GETTER_EXPORT))
                c_after=linux.complete()
                loaded.check();c_check(c_address,c_text)
                row=dict(index=index,specification=spec,model=model(spec),
                         subject=mapping_record(hia,spec,before,after,status),
                         linux=dict(mapping_record(linux,spec,c_before,c_after,c_status),
                                    original_entries=c_entries))
                stream.write(encoded(row)+"\n");stream.flush()
                verify_protected_row(row,index,spec)
                entries+=c_entries;categories[spec["kind"]]+=1
            finally:hia.close();linux.close()
    finish_load(loaded,load,trace.parent,"protected-subject")
    c_check(c_address,c_text)
    after_text=trace.with_name("protected-linux.after.text")
    after_text.write_bytes(C.string_at(c_address,len(c_text)))
    loads=trace.with_name("protected-loads.json")
    saved(loads,dict(subject=load,linux=dict(library=reference["library"],load_address=c_address,
                                           before=identity(before_text),after=identity(after_text))))
    print(encoded(dict(status="PASS",native_calls=sum(categories.values()),categories=dict(categories),
                       wrapper_calls=sum(categories.values()),getter_calls=sum(categories.values()),
                       observed_original_entries=entries,phase_counts=dict(counts),
                       trace=identity(trace),events=identity(event_path),loads=identity(loads))))

def protected_command(python,build_path,reference_path,trace):
    return [python,"-I","-S","-B",str(Path(__file__).resolve()),"--protected-worker",str(build_path),
            "--reference-report",str(reference_path),"--trace",str(trace)]

def acquire_protected(output,build_path,reference,python):
    trace=output/"protected.jsonl.gz"
    argv=protected_command(python,build_path,Path(reference["output"])/"report.json",trace)
    process=subprocess.run(argv,capture_output=True,timeout=240)
    (output/"protected.stdout").write_bytes(process.stdout)
    (output/"protected.stderr").write_bytes(process.stderr)
    receipt=dict(argv=argv,exit_code=process.returncode,stdout=identity(output/"protected.stdout"),
                 stderr=identity(output/"protected.stderr"))
    for key,path in (("trace",trace),("loads",output/"protected-loads.json"),
                     ("events",output/"protected-events.jsonl.gz")):
        receipt[key]=identity(path) if path.exists() else None
    saved(output/"protected-process.json",receipt)
    return receipt

def verify_protected(receipt,build_path,reference,python):
    expected_argv=protected_command(python,build_path,Path(reference["output"])/"report.json",
                                    receipt["trace"]["path"])
    same(receipt["argv"],expected_argv,"Protected command changed")
    same(receipt["exit_code"],0,"Protected worker failed")
    for name in ("stdout","stderr","trace","loads","events"):
        same(identity(receipt[name]["path"]),receipt[name],"Changed protected "+name)
    same(Path(receipt["stderr"]["path"]).read_bytes().hex(),"","Protected diagnostics")
    counts=Counter();categories=Counter();entries=0
    with gzip.open(receipt["trace"]["path"],"rt",encoding="utf-8") as stream, \
         gzip.open(receipt["events"]["path"],"rt",encoding="utf-8") as events:
        for index,spec in enumerate(protected_schedule()):
            raw=stream.readline();native.require(bool(raw),"Missing protected record")
            row=strict(raw);verify_protected_row(row,index,spec)
            verify_row_events(events,"protected",index,spec,row)
            categories[spec["kind"]]+=1;entries+=row["linux"]["original_entries"]
            for name in ("HIA","wrapper","getter"):counts["protected-"+name]+=1
        same(stream.read(),"","Trailing protected records")
        same(events.read(),"","Trailing protected call events")
    loads=strict(Path(receipt["loads"]["path"]).read_bytes())
    same(sorted(loads),["linux","subject"],"Unexpected protected load records")
    verify_load(loads["subject"],strict(Path(build_path).read_bytes()))
    verify_load(loads["linux"],reference)
    total=sum(categories.values())
    summary=dict(status="PASS",native_calls=total,categories=dict(categories),wrapper_calls=total,
                 getter_calls=total,observed_original_entries=entries,phase_counts=dict(counts),
                 trace=receipt["trace"],events=receipt["events"],loads=receipt["loads"])
    same(strict(Path(receipt["stdout"]["path"]).read_bytes()),summary,"Protected summary differs")
    return dict(calls=total,categories=dict(categories),original_entries=entries,
                resident_page_bytes_compared=total*4096*4)

def counts_summary(ordinary,protected):
    total=ordinary["calls"]+protected["calls"]+3
    return dict(ordinary_calls=ordinary["calls"],ordinary_categories=ordinary["categories"],
                ordinary_families=ordinary["families"],protected_calls=protected["calls"],
                protected_categories=protected["categories"],
                subject_calls=ordinary["calls"]+protected["calls"],
                incorrect_variant_calls=3,hia_calls_including_incorrect=total,
                linux_wrapper_calls=total,linux_getter_calls=total,
                linux_original_algorithm_entries=ordinary["original_entries"]+protected["original_entries"]+3,
                ordinary_original_entries=ordinary["original_entries"],
                protected_original_entries=protected["original_entries"],
                ordinary_root_and_guard_bytes_compared=ordinary["root_and_guard_bytes_compared"],
                protected_resident_page_bytes_compared=protected["resident_page_bytes_compared"],
                actual_call_events=6*total,
                phase_counts={phase+"-"+entry:count
                              for phase,count in (("ordinary",ordinary["calls"]),
                                                  ("protected",protected["calls"]),("incorrect",3))
                              for entry in ("HIA","wrapper","getter")})

def verify_report(report):
    same(report["schema"],SCHEMA,"Wrong schema");same(report["status"],"PASS","Incomplete run")
    same(report["scope"],SCOPE,"Scope changed")
    same(report["literal_checks"],catalog.literal_checks(),"Fixed literals changed")
    abi=contract();output=Path(report["output"])
    same(abi["exports"],{EXPORT:dict(parameters=[7,1,1,1,1],effects=12)},"Wrong mutable-view ABI")
    for name,row in report["inputs"].items():
        path=Path(name)
        native.require(not path.is_absolute() and all(p not in ("",".","..") for p in name.split("/")),
                       "Invalid source-relative path")
        same(identity(ROOT/path),row,"Source identity changed")
        same((output/"source-inputs"/path).read_bytes().hex(),(ROOT/path).read_bytes().hex(),
             "Source snapshot changed")
    same(report["inputs"],inputs(),"Source closure changed")
    same(identity(report["python"]["path"]),report["python"],"Python changed")
    build=verify_build_reference(report["build_report"],abi["exports"],identity(author.SOURCE))
    native.verify_build(build);verify_load(report["loaded_subject"],build)
    verify_reference(report["linux_reference"]);verify_load(report["loaded_linux"],report["linux_reference"])
    for name in ("journal","call_events"):
        same(identity(report[name]["path"]),report[name],"Changed actual "+name)
    with gzip.open(report["journal"]["path"],"rt",encoding="utf-8") as stream, \
         gzip.open(report["call_events"]["path"],"rt",encoding="utf-8") as events:
        ordinary=verify_ordinary_records(stream,events)
        verify_controls(report["controls"],abi["exports"],events)
        same(events.read(),"","Trailing actual call events")
    protected=verify_protected(report["protected"],Path(report["build_report"]["path"]),
                               report["linux_reference"],report["python"]["path"])
    summary=counts_summary(ordinary,protected)
    for name,value in summary.items():same(report[name],value,"Changed count/observation summary "+name)
    same(report["artifacts"],artifacts(output),"Artifact inventory changed")
    return dict(status="PASS",saved_ordinary_calls=ordinary["calls"],saved_protected_calls=protected["calls"],
                saved_incorrect_calls=3,saved_linux_wrapper_calls=summary["linux_wrapper_calls"],
                saved_linux_getter_calls=summary["linux_getter_calls"],
                saved_original_algorithm_entries=summary["linux_original_algorithm_entries"],
                saved_actual_call_events=summary["actual_call_events"],
                saved_ordinary_categories=ordinary["categories"],static_builds_recomputed=4,
                static_export_paths_recomputed=4,new_subject_calls=0,new_linux_wrapper_calls=0,
                new_linux_getter_calls=0,new_compiler_calls=0,new_library_loads=0)

def campaign(args):
    output=args.output.resolve();output.mkdir(parents=True,exist_ok=False)
    abi=contract()
    same(abi["exports"],{EXPORT:dict(parameters=[7,1,1,1,1],effects=12)},"Wrong mutable-view ABI")
    report=dict(schema=SCHEMA,status="FAIL",output=str(output),scope=SCOPE,
                python=identity(sys.executable),literal_checks=catalog.literal_checks())
    try:
        if args.build_report:
            build_path=args.build_report.resolve();build=strict(build_path.read_bytes())
            same(build["source"],identity(author.SOURCE),"Wrong supplied correct source")
            same(build["exports"],abi["exports"],"Wrong supplied correct exports")
            native.verify_build(build)
        else:
            build=native.build(output/"build",author.SOURCE,abi["exports"],
                               args.core_compiler,args.disjoint_compiler_dir)
            build_path=output/"build/report.json"
        report["build_report"]=identity(build_path);report["inputs"]=source_snapshot(output)
        loaded=native.Loaded(build);subject_load=load_record(loaded,output,"loaded-subject")
        oracle,c_address,c_text,reference=linux_reference(output/"linux-reference")
        report["linux_reference"]=reference
        c_before=output/"loaded-linux.before.text";c_before.write_bytes(C.string_at(c_address,len(c_text)))
        counts=Counter();categories=Counter();families=Counter();entries=compared=0
        retained=None;previous=None
        journal=output/"observations.jsonl.gz";event_path=output/"call-events.jsonl.gz"
        with gzip.open(journal,"xt",encoding="utf-8") as stream, \
             gzip.open(event_path,"xt",encoding="utf-8") as events:
            for index,spec in enumerate(ordinary_schedule()):
                if spec["allocation_step"]==0:
                    owners=(Buffer(spec),Buffer(spec));expected_before=initial_root(spec)
                    if spec["kind"]=="recovery":retained=owners
                else:
                    native.require(retained is not None and previous is not None,"Missing retained owner pair")
                    owners=retained;expected_before=previous
                row=observe_pair(loaded,oracle,c_address,c_text,spec,index,owners,events,counts,"ordinary")
                stream.write(encoded(row)+"\n");stream.flush()
                after=verify_observation(row,index,spec,expected_before)
                if spec["kind"]=="recovery":previous=after
                categories[spec["kind"]]+=1;families[spec["case"]["family"]]+=1
                entries+=row["linux"]["original_entries"];compared+=len(expected_before)*4
            report["controls"]=controls(output,args,abi["exports"],oracle,c_address,c_text,events,counts)
        report.update(journal=identity(journal),call_events=identity(event_path))
        ordinary=dict(calls=sum(categories.values()),categories=dict(categories),families=dict(families),
                      original_entries=entries,root_and_guard_bytes_compared=compared)
        receipt=acquire_protected(output,build_path,reference,str(Path(sys.executable).resolve()))
        report["protected"]=receipt
        protected=verify_protected(receipt,build_path,reference,str(Path(sys.executable).resolve()))
        summary=counts_summary(ordinary,protected)
        same(dict(counts),{key:value for key,value in summary["phase_counts"].items()
                           if not key.startswith("protected-")},"Actual parent call phases differ")
        report.update(summary)
        finish_load(loaded,subject_load,output,"loaded-subject");report["loaded_subject"]=subject_load
        c_check(c_address,c_text)
        c_after=output/"loaded-linux.after.text";c_after.write_bytes(C.string_at(c_address,len(c_text)))
        report["loaded_linux"]=dict(library=reference["library"],load_address=c_address,
                                   before=identity(c_before),after=identity(c_after))
        same(report["inputs"],inputs(),"Inputs changed during qualification")
        report["artifacts"]=artifacts(output);report["status"]="PASS";answer=verify_report(report)
    except BaseException as error:
        report.update(status="FAIL",error=repr(error));raise
    finally:saved(output/"report.json",report)
    print(encoded(answer))

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--core-compiler",type=Path)
    parser.add_argument("--disjoint-compiler-dir",type=Path)
    parser.add_argument("--build-report",type=Path)
    parser.add_argument("--output",type=Path)
    parser.add_argument("--protected-worker",type=Path)
    parser.add_argument("--reference-report",type=Path)
    parser.add_argument("--trace",type=Path)
    args=parser.parse_args()
    if args.protected_worker:
        if not args.reference_report or not args.trace:parser.error("Protected worker requires reference and trace")
        protected_worker(args.protected_worker.resolve(),args.reference_report.resolve(),args.trace.resolve())
    else:
        if not args.core_compiler or not args.disjoint_compiler_dir or not args.output:
            parser.error("Acquisition requires both compilers and an output directory")
        campaign(args)
if __name__=="__main__":main()
