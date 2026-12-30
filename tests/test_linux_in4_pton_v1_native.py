#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Ordinary native qualification of bounded Linux IPv4 parsing and actual end publication."""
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
import linux_in4_pton_v1_cases as catalog
import check_linux_in4_pton_v1_host_reference as reference_check
import hia_primitives_native as native
import linux_in4_pton_v1_memory as memory
SCHEMA="heptakernel.linux-in4-pton-native.v1"
SOURCE=ROOT/"src/linux_in4_pton_v1.hepta"
ABI=ROOT/"compatibility/native-linux-in4-pton-v1-abi.json"
LOCK=ROOT/"compatibility/native-linux-in4-pton-v1-linux-source-lock.json"
HOST_LOCK=ROOT/"compatibility/native-linux-in4-pton-v1-host-reference-lock.json"
INPUT_LOCK=ROOT/"compatibility/native-linux-in4-pton-v1-native-input-lock.json"
INPUT_LOCK_SHA256="878733dac2caa172fdfdd31c9e844e51957fe61d22384d057ded6a1a2758677c"
SOURCE_SHA256="75723e12cf6d7bf98286890535b82915e4597f2be8f9a4a7291a67a077ad186b"
ABI_SHA256="cc8820e111b03239a7ab9f400338d0653c967b9e2a7c28ab71b34e9cbdf9fbd6"
SOURCE_LOCK_SHA256="3214280877531c2aa596640f08791e3faee5568dfa494cbfaea38b35d3c92118"
REF=ROOT/"tests/linux_reference/in4_pton_v1_locked"
SHIM=ROOT/"tests/linux_reference/in4_pton_v1_shim"
WRAPPER=ROOT/"tests/linux_reference/in4_pton_v1.c"
HOST_DOC=ROOT/"docs/native-linux-in4-pton-v1-host-reference.md"
HOST_LOCK_SHA256="75ffb4408eb3534fff254f7a824406992d6cd5c243b355a80b01d8fa04bad2ba"
REFERENCE_CHECK_SHA256="f4448d329d392a0a8b729f7b50ff9e838ab1eb96b2d645bab2cefd2b523d08b1"
LINUX_COMMIT="7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
EXPORT="native_linux_in4_pton_v1"
EXPORTS=(EXPORT,)
ORACLE_MAP={EXPORT:"reference_linux_in4_pton_v1"}
GETTER_EXPORT="reference_linux_in4_pton_observations_v1"
ORACLE_NAMES=tuple(ORACLE_MAP.values())+(GETTER_EXPORT,)
VARIANTS=("octet-limit-256","colon-not-terminator","skip-failed-end")
VARIANT_IDENTITIES={
 "octet-limit-256":(15050,"18444f62d38efcdb28c59daec2c1579a1a36755ff14652158009e5f9f9661142"),
 "colon-not-terminator":(15050,"ae4b9329da4e7e3eaf8c802f1f992f2d80fe0d29f18f7ae84392a9cd27605e60"),
 "skip-failed-end":(15029,"0b1ce77e423f25d7e876df9199580cc78e78084c088d98e071cce0f22de5a4f0")}
ORDINARY_COUNT=1076
CASE_FIELDS=("id","family","export","roots","scalars")
MASK64=(1<<64)-1
MASK32=(1<<32)-1
MAX_VIEW=(1<<31)-1
MIN_CANONICAL_NEGATIVE=(1<<64)-(1<<31)
BAD_SHAPE=(-256)&MASK64
GUARD_BYTES=32
REFERENCE_ENV={"PATH":"/usr/bin:/bin","LC_ALL":"C"}
DEPENDENCY_TARGET="heptakernel-in4-pton-reference"
REFERENCE_FLAGS=["-std=gnu11","-O2","-fsigned-char","-fno-strict-overflow","-fwrapv",
 "-fno-builtin","-fno-inline","-fno-strict-aliasing","-fno-tree-loop-distribute-patterns",
 "-fno-tree-vectorize","-fno-tree-slp-vectorize","-fno-stack-protector","-fvisibility=hidden",
 "-ffunction-sections","-fdata-sections","-Werror=implicit-function-declaration","-nostdinc",
 "-nostdlib","-shared","-fPIC","-Wl,--gc-sections","-Wl,--no-undefined","-Wl,-Bsymbolic",
 "-Wl,--build-id=none","-Wl,-z,noexecstack"]
REFERENCE_SUFFIX=["-MD","-MF","{output}/oracle.d","-MT","heptakernel-in4-pton-reference",
 "-I{output}/include","-o","{output}/linux-in4-pton.so","{output}/oracle.c"]
REFERENCE_FILE_COUNT=12
SCOPE=dict(logical_parameters={EXPORT:[6,7,1,1]},physical_argument_words={EXPORT:6},
 ordinary_allocations_per_triplet={EXPORT:4},result_packet_bytes=12,
 guard_minimum_bytes_per_side=GUARD_BYTES,allocation_extra_alignment_bytes=7,
 requested_actual_root_alignments=list(range(8)),complete_resident_roots_observed=True,
 complete_raw_u64_integer_arguments_retained=True,canonical_int32_required=True,
 noncanonical_integer_arguments_refused_before_data=True,low32_projection_not_used=True,
 complete_raw_u64_view_lengths_retained=True,accepted_views_fully_resident=True,
 actual_shape_metadata_probes_separate_from_owned_extents=True,
 stable_pairwise_disjoint_views_required=True,readonly_source_root=True,exclusive_result_root=True,
 all_bounded_refusals_preserve_complete_packet=True,ordinary_failure_preserves_old_IPv4_bytes=True,
 ordinary_failure_publishes_actual_end=True,successful_result_contains_four_network_order_octets=True,
 nonnegative_length_uses_virtual_NUL=True,every_negative_length_requires_resident_first_NUL=True,
 signed_plain_char_delimiter_priority=True,wrapping_int_original_configuration=True,
 zero_length_performs_no_source_access=True,zero_length_still_calls_original_and_publishes_end=True,
 source_and_result_prefix_suffix_guards_observed=True,
 same_allocation_groups=2,same_allocation_calls=8,caller_update_events=2,
 native_individual_load_store_trace_claimed=False,final_bytes_are_not_a_per_store_trace=True,
 source_interpreter_trace_not_replayed_as_native=True,source_author_or_interpreter_rerun=False,
 existing_incorrect_source_bytes_reused=True,original_catalog_only_adds_native_family_labels=True,
 original_C_entry_counter_observed=True,upper_word_fixed_zero=True,warning_request_counter_present=False,
 serial_wrapper_getter_required=True,concurrent_counter_semantics_claimed=False,
 original_C_regions=("xdigit2bin","in4_pton","hex_to_bin","strlen","memcpy"),
 original_C_macro_blocks=("IN6PTON",),whole_original_translation_units_compiled=False,
 whole_original_sources_retained=True,original_consumers_executed=False,original_kernel_tests_executed=False,
 protected_scope="Ordinary owned host pages in isolated children; shape/integer no-access and missing-read refusal are distinct.",
 new_runtime_integration=False,guest_calls=0,default_runtime_adopted=False,
 physical_memory_operations=False,unchanged_native_stack_budget=65536,full_linux_acceptance="HOLD")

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

def exact_u64(value,message):
    native.require(type(value) is int and 0<=value<=MASK64,message)
    return value

def exact_hex(value,message):
    native.require(type(value) is str,message)
    try:raw=bytes.fromhex(value)
    except ValueError as error:raise ValueError(message) from error
    same(raw.hex(),value,message)
    return raw

def contract():
    same(native.sha(SOURCE.read_bytes()),SOURCE_SHA256,"Frozen correct HIA bytes changed")
    same(native.sha(ABI.read_bytes()),ABI_SHA256,"Frozen ABI bytes changed")
    same(native.sha(LOCK.read_bytes()),SOURCE_LOCK_SHA256,"Frozen original source lock changed")
    abi=strict(ABI.read_bytes());same(abi["exports"],abi_exports(),"Fixed six-word ABI changed")
    same((abi["result_view_bytes"],abi["maximum_source_length"]),(12,MAX_VIEW),"Fixed view bounds changed")
    return abi

def variant_source(variant):
    native.require(variant in VARIANTS,"Unknown fixed incorrect source")
    raw=(ROOT/"tests/fixtures/linux_in4_pton_v1/native-variants"/(variant+".hepta")).read_bytes()
    same((len(raw),native.sha(raw)),VARIANT_IDENTITIES[variant],"Existing wrong HIA bytes changed")
    return raw

def ordinary_cases():
    rows=[dict(row,family="frozen-source-catalog") for row in catalog.ordinary_cases()]
    same(len(rows),ORDINARY_COUNT,"Frozen original case schedule changed")
    return rows

def raw_shape_cases():
    return [dict(row,family="frozen-invalid-metadata") for row in catalog.invalid_shape_cases()]

def control_cases():
    result=[]
    for row in catalog.controls():
        result.append(dict(row,family="frozen-source-control",
            wrong_roots_after={"source":row["roots"]["source"],"result":row["wrong_result"]}))
    return result

def literal_checks():return catalog.literal_checks()

def abi_exports():
    return {EXPORT:dict(parameters=[6,7,1,1],effects=14)}

def root_names(case):
    native.require(case["export"]==EXPORT,"Unknown IPv4 export")
    return ("source","result")

def case_inputs(case):
    names=root_names(case)
    native.require(type(case["roots"]) is dict and set(case["roots"])==set(names),"Wrong actual roots")
    roots={name:exact_hex(case["roots"][name],"Complete actual root hex required") for name in names}
    scalars=case["scalars"]
    native.require(type(scalars) is dict and set(scalars)=={"srclen","delimiter"},"Wrong scalar arguments")
    for value in scalars.values():exact_u64(value,"Exact original full-width scalar required")
    lengths=case.get("declared_lengths",{name:len(raw) for name,raw in roots.items()})
    native.require(type(lengths) is dict and set(lengths)==set(names),"Wrong declared-length set")
    for value in lengths.values():exact_u64(value,"Exact full-width declared length required")
    admitted_metadata=(lengths["source"]<=MAX_VIEW and lengths["result"]==12 and
                       all(value<=MAX_VIEW or value>=MIN_CANONICAL_NEGATIVE for value in scalars.values()))
    if admitted_metadata:
        same(lengths,{name:len(raw) for name,raw in roots.items()},
             "Every metadata-admitted actual view must be fully resident")
    return roots,dict(lengths)

def classification(case):
    """Predict only read availability for C admission; never derive the actual C status or packet."""
    roots,lengths=case_inputs(case)
    if lengths["source"]>MAX_VIEW or lengths["result"]!=12:return "refused-shape"
    count=catalog.signed(case["scalars"]["srclen"]);delimiter=catalog.signed(case["scalars"]["delimiter"])
    if count is None or delimiter is None:return "refused-noncanonical-int"
    negative=count<0;source=roots["source"]
    if negative:
        count=source.find(b"\0")
        if count<0:return "refused-negative-length-NUL"
    if count==0:return "admitted-negative-empty" if negative else "admitted-zero-length"
    position=groups=value=0;digits=False
    while True:
        if position>=count:return "admitted-negative-complete-decision" if negative else "admitted-count-boundary"
        if position>=len(source):return "refused-required-source-byte"
        byte=source[position];signed_byte=byte if byte<128 else byte-256
        if byte==0 or signed_byte==delimiter or byte==58:
            return "admitted-negative-complete-decision" if negative else "admitted-source-terminator"
        if byte==46:
            if not digits or groups==3:
                return "admitted-negative-complete-decision" if negative else "admitted-complete-failure"
            groups+=1;value=0;digits=False
        elif 48<=byte<=57:
            value=value*10+byte-48
            if value>255:return "admitted-negative-complete-decision" if negative else "admitted-complete-failure"
            digits=True
        else:
            return "admitted-negative-complete-decision" if negative else "admitted-complete-failure"
        position+=1

def public_case(case,control=False):
    fields=set(CASE_FIELDS)
    if "declared_lengths" in case:fields.add("declared_lengths")
    extras={"variant","wrong_return_code","wrong_result","wrong_roots_after"} if control else set()
    native.require(type(case) is dict and set(case)==fields|extras,"Unexpected case fields")
    native.require(all(type(case[name]) is str and case[name] for name in ("id","family")),"Exact labels required")
    roots,lengths=case_inputs(case)
    if control:
        native.require(case["variant"] in VARIANTS,"Unknown incorrect template")
        exact_u64(case["wrong_return_code"],"Full wrong-return witness required")
        wrong=exact_hex(case["wrong_result"],"Original wrong-packet witness required")
        same(len(wrong),12,"Wrong-packet witness must contain twelve bytes")
        same(case["wrong_roots_after"],{"source":case["roots"]["source"],"result":case["wrong_result"]},
             "Wrong-root witness must preserve original source bytes")
    return {**{name:case[name] for name in fields},
            "oracle_entry":ORACLE_MAP[case["export"]],"classification":classification(case)}

def model(case):
    public_case(case,"variant" in case)
    result=catalog.expected(case)
    native.require(type(result) is dict and set(result)=={"return_code","roots_after"},"Unexpected independent model")
    exact_u64(result["return_code"],"Full model return required")
    roots,_=case_inputs(case)
    same(sorted(result["roots_after"]),sorted(roots),"Model actual root set changed")
    for name,raw in roots.items():
        same(len(exact_hex(result["roots_after"][name],"Complete model final root required")),len(raw),
             "Model actual extent changed")
    admitted=classification(case).startswith("admitted-")
    same(result["roots_after"]["source"],case["roots"]["source"],"Readonly source changed")
    if not admitted:
        same(result["return_code"],BAD_SHAPE,"Refused model return differs")
        same(result["roots_after"],case["roots"],"Bounded refusal mutated the packet")
    else:
        native.require(result["return_code"] in (0,1),"Original result must be a parse status")
        packet=bytes.fromhex(result["roots_after"]["result"])
        same(len(packet),12,"Admitted packet must remain twelve bytes")
        native.require(int.from_bytes(packet[4:],"little")<=len(roots["source"]),
                       "Actual end may not escape resident or one-past source")
        if result["return_code"]==0:
            same(packet[:4].hex(),roots["result"][:4].hex(),"Ordinary failure discarded the old IPv4 bytes")
    return dict(**result,original_entries=int(admitted))

def inputs():
    same(native.sha(INPUT_LOCK.read_bytes()),INPUT_LOCK_SHA256,"Fixed native input inventory changed")
    lock=strict(INPUT_LOCK.read_bytes())
    same((lock["source_files"],lock["reference_source_files"],lock["baseline_files"],
          lock["donor_source_files"],lock["wrong_source_files"]),(15,17,50,4,3),
         "Frozen source/baseline/donor inventory changed")
    paths={INPUT_LOCK,Path(__file__).resolve(),Path(memory.__file__).resolve(),
           Path(reference_check.__file__).resolve(),HOST_LOCK,WRAPPER,HOST_DOC,
           ROOT/"tests/replay_linux_in4_pton_v1.py",ROOT/"tools/linux_in4_pton_v1.mk"}
    seen=set()
    for row in lock["files"]:
        name=row["path"]
        native.require(type(name) is str and not Path(name).is_absolute() and
                       all(part not in ("",".","..") for part in name.split("/")),"Noncanonical frozen path")
        native.require(name not in seen,"Duplicate frozen input");seen.add(name)
        path=ROOT/name;raw=path.read_bytes()
        same(len(raw),row["bytes"],"Frozen input size differs")
        same(native.sha(raw),row["sha256"],"Frozen input SHA differs")
        same(hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest(),row["git_blob"],
             "Frozen input Git identity differs")
        paths.add(path)
    same(len(seen),89,"Frozen input count changed")
    reference_files()
    paths.update(ROOT/row["local_path"] for row in strict(HOST_LOCK.read_bytes())["fixture_sources"])
    for directory in (REF,SHIM):
        paths.update(p for p in directory.rglob("*") if p.is_file() and not p.name.startswith(".hepta-lock-"))
    for path in paths:native.require(path.is_file(),"Required input missing: "+str(path))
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
                if candidate.is_file() and candidate not in visited:paths.add(candidate);pending.append(candidate)
    return {str(p.resolve().relative_to(ROOT)):identity(p) for p in sorted(paths)}

def guard_pattern(role,side,length):
    native.require(role in tuple(a+"-"+b for a in ("hia","linux") for b in ("source","result")) and
                   side in ("left","right") and GUARD_BYTES<=length<=GUARD_BYTES+7,"Invalid guard description")
    seed=hashlib.sha256(("in4-pton-v1/"+role+"/"+side).encode("ascii")).digest()
    return (seed*2)[:length]

def alignments(case,index):
    native.require(type(index) is int and index>=0,"Invalid call index")
    root_names(case)
    return {"source":index%8,"result":(index//8)%8}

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
    roots,_=case_inputs(case);alignment=alignments(case,index)
    return {name:OwnedBuffer(raw,side+"-"+name,alignment[name]) for name,raw in roots.items()}

def pair_snapshot(pair):
    native.require(set(pair)=={"source","result"},"Wrong physical root set")
    return {name:value.snapshot() for name,value in pair.items()}

def root_hex(snapshot):
    raw=exact_hex(snapshot["bytes_hex"],"Complete observed allocation hex required")
    begin=snapshot["root_offset"];size=snapshot["root_bytes"]
    native.require(type(begin) is int and type(size) is int and 0<=begin<=len(raw) and
                   0<=size<=len(raw)-begin,"Observed root outside allocation")
    return raw[begin:begin+size].hex()

def physical_arguments(case,before):
    names=root_names(case);same(sorted(before),sorted(names),"Physical root set differs")
    roots,lengths=case_inputs(case)
    args=[before["source"]["root_address"],lengths["source"],
          before["result"]["root_address"],lengths["result"],
          case["scalars"]["srclen"],case["scalars"]["delimiter"]]
    for value in args:exact_u64(value,"Exact full physical argument required")
    return args

def verify_memory(observation,case,index,side,roots_after):
    native.require(type(observation) is dict and set(observation)=={"before","after"},"Unexpected memory fields")
    roots,_=case_inputs(case);names=root_names(case);alignment=alignments(case,index)
    before=observation["before"]
    native.require(type(before) is dict and set(before)==set(names),"Missing or fabricated actual roots")
    same(sorted(roots_after),sorted(names),"Final observed root set differs")
    wanted_before={};wanted_after={}
    for name in names:
        initial=roots[name];final=exact_hex(roots_after[name],"Complete final root required")
        address=before[name]["address"]
        wanted_before[name]=snapshot_value(address,initial,side+"-"+name,alignment[name],initial)
        wanted_after[name]=snapshot_value(address,initial,side+"-"+name,alignment[name],final)
    same(observation,dict(before=wanted_before,after=wanted_after),
         "Complete allocations, roots, alignments, guards or actual final bytes differ")
    return physical_arguments(case,wanted_before)

def verify_disjoint(hia,linux):
    names=set(hia["buffers"]["before"])
    same(sorted(names),["result","source"],"Wrong physical root arity")
    same(sorted(linux["buffers"]["before"]),sorted(names),"Reference root arity differs")
    spans=[]
    for target in (hia,linux):
        for item in target["buffers"]["before"].values():
            spans.append((item["address"],item["address"]+item["allocation_bytes"]))
    spans.sort();same(len(spans),4,"Four independent actual allocations required")
    native.require(all(a[1]<=b[0] for a,b in zip(spans,spans[1:])),"Actual allocations overlap")

def verify_target(target,case,index,side,result,roots_after):
    native.require(type(target) is dict and set(target)=={"result","roots_after","buffers"},"Unexpected target record")
    exact_u64(target["result"],"Exact target return required")
    same(target["result"],result,"Target return differs")
    same(target["roots_after"],roots_after,"Complete actual final roots differ")
    return verify_memory(target["buffers"],case,index,side,roots_after)

def linux_observation(observation,word):
    exact_u64(word,"Exact original observation word required")
    return dict(**observation,observations=word,original_entries=word&MASK32,
                observation_upper_word=word>>32)

def verify_observation(row,index,case,buffer_index=None):
    if buffer_index is None:buffer_index=index
    expected=model(case);public=public_case(case)
    native.require(type(row) is dict and set(row)==set(public)|{"index","model","hia","linux"},
                   "Unexpected complete observation fields")
    same({k:row[k] for k in set(public)|{"index","model"}},
         dict(index=index,**public,model=expected),"Raw case/model/order differs")
    verify_target(row["hia"],case,buffer_index,"hia",expected["return_code"],expected["roots_after"])
    linux=row["linux"]
    native.require(type(linux) is dict and set(linux)=={"result","roots_after","buffers",
                   "observations","original_entries","observation_upper_word"},"Unexpected C observation fields")
    base={k:linux[k] for k in ("result","roots_after","buffers")}
    verify_target(base,case,buffer_index,"linux",expected["return_code"],expected["roots_after"])
    same(linux,linux_observation(base,expected["original_entries"]),"C actual entry count or fixed upper word differs")
    verify_disjoint(row["hia"],linux)
    return expected

def reference_files():
    same(native.sha(Path(reference_check.__file__).read_bytes()),REFERENCE_CHECK_SHA256,
         "Frozen original-reference checker changed")
    same(native.sha(HOST_LOCK.read_bytes()),HOST_LOCK_SHA256,"Frozen host reference lock changed")
    same(native.sha(LOCK.read_bytes()),SOURCE_LOCK_SHA256,"Complete original-source lock differs")
    files,host=reference_check.reference_files()
    same(len(files),REFERENCE_FILE_COUNT,"Exact original C input count differs")
    same(host["required_actual_C_dependency_files"],sorted(files),"Exact C input membership differs")
    same(host["compile_environment"],REFERENCE_ENV,"Frozen C environment differs")
    same(host["required_compile_flags"],REFERENCE_FLAGS,"Frozen C flags differ")
    same(host["compile_recipe_suffix"],REFERENCE_SUFFIX,"Frozen C recipe differs")
    same(host["expected_exports"],list(ORACLE_NAMES),"Original C exports differ")
    same(host["expected_undefined_imports"],[],"Original C imports are forbidden")
    same(reference_check.EXPORTS,ORACLE_NAMES,"Reference checker export order differs")
    same(reference_check.FLAGS,REFERENCE_FLAGS,"Reference checker flags differ")
    same(reference_check.ENVIRONMENT,REFERENCE_ENV,"Reference checker environment differs")
    same(reference_check.SUFFIX,REFERENCE_SUFFIX,"Reference checker recipe differs")
    return files

def reference_argv(compiler,output):
    suffix=[value.replace("{output}",str(output)) for value in REFERENCE_SUFFIX]
    return [str(compiler),*REFERENCE_FLAGS,*suffix]

def bind_reference(library):
    function=getattr(library,ORACLE_MAP[EXPORT])
    function.argtypes=[C.c_void_p,C.c_uint64,C.c_void_p,C.c_uint64,C.c_uint64,C.c_uint64]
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
    same(resolved,expected,"Actual C dependency set differs from the exact retained inputs")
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
    exports=[];undefined=[]
    for at in range(0,len(symbols),24):
        name,info,visibility,section,value,size=struct.unpack_from("<IBBHQQ",symbols,at)
        text=strings[name:].split(b"\0",1)[0].decode()
        if info>>4 in (1,2):
            if section and visibility in (0,3):exports.append(text)
            if not section and text:undefined.append(text)
    same(sorted(exports),sorted(ORACLE_NAMES),"Unexpected original C dynamic export")
    same(undefined,[],"Original C library has an external undefined import")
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
    receipt=dict(schema="heptakernel.linux-in4-pton-host-oracle.v1",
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
    path=output/"linux-in4-pton.so";parsed=inspect_reference(path)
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
    return dict(result=result,roots_after={name:root_hex(value) for name,value in after.items()},
                buffers=dict(before=before,after=after))

def invoke_getter(events,counts,phase,index,function):
    common=dict(phase=phase,index=index,entry=GETTER_EXPORT,arguments=[],buffers=None)
    events.write(encoded(dict(common,event="attempt"))+"\n");events.flush()
    result=int(function())
    exact_u64(result,"Actual getter return outside u64");counts[phase]+=1
    events.write(encoded(dict(common,event="return",result=result))+"\n");events.flush()
    return result

def call_triplet(loaded,oracle,c_address,c_text,events,counts,phase,index,case,buffer_index,pairs=None):
    public_case(case,"variant" in case)
    if pairs is None:
        hia_pair=buffer_pair(case,buffer_index,"hia");linux_pair=buffer_pair(case,buffer_index,"linux")
    else:hia_pair,linux_pair=pairs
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
    wrong=(case["wrong_return_code"],case["wrong_roots_after"])
    wanted=(correct["return_code"],correct["roots_after"])
    native.require(wrong!=wanted and correct["original_entries"]==1,"Incorrect template has no admitted witness")
    native.require(type(row) is dict and set(row)==set(public)|{
        "index","variant","model","hia","linux","discrepancy_detected"},"Unexpected incorrect observation")
    same({k:row[k] for k in set(public)|{"index","variant","model"}},
         dict(index=index,variant=case["variant"],**public,model=correct),
         "Wrong-template witness metadata differs")
    same(row["discrepancy_detected"],True,"Incorrect witness discrepancy missing")
    verify_target(row["hia"],case,ORDINARY_COUNT+index,"hia",*wrong)
    linux=row["linux"]
    native.require(type(linux) is dict and set(linux)=={
        "result","roots_after","buffers","observations","original_entries","observation_upper_word"},
        "Unexpected incorrect witness original-C fields")
    base={k:linux[k] for k in ("result","roots_after","buffers")}
    verify_target(base,case,ORDINARY_COUNT+index,"linux",*wanted)
    same(linux,linux_observation(base,1),"Original C must execute once for wrong-template witness")
    verify_disjoint(row["hia"],linux)
    return wrong

def controls(output,args,exports,reference,c_address,c_text,events,counts):
    specifications=list(control_cases())
    same([case["variant"] for case in specifications],list(VARIANTS),"Wrong incorrect implementation schedule")
    result=[]
    for index,case in enumerate(specifications):
        variant=case["variant"];directory=output/"controls"/variant
        directory.mkdir(parents=True,exist_ok=False)
        source=directory/"incorrect.hepta";source.write_bytes(variant_source(variant))
        build=native.build(directory/"build",source,exports,args.core_compiler,args.disjoint_compiler_dir)
        loaded=native.Loaded(build);record=load_record(loaded,directory,"hia")
        hia,linux=call_triplet(loaded,reference,c_address,c_text,events,counts,"incorrect",index,case,ORDINARY_COUNT+index)
        row=dict(index=index,variant=variant,**public_case(case,True),model=model(case),hia=hia,linux=linux,
                 discrepancy_detected=(hia["result"],hia["roots_after"])!=
                                     (linux["result"],linux["roots_after"]))
        observation=directory/"observation.json";saved(observation,row)
        verify_control_observation(row,index,case)
        finish_load(loaded,record,directory,"hia")
        result.append(dict(variant=variant,source=identity(source),build=identity(directory/"build/report.json"),
                           loaded=record,observation=identity(observation)))
    return result

def verify_controls(rows,exports):
    specifications=list(control_cases())
    same(len(rows),3,"Incorrect implementation count differs")
    same([case["variant"] for case in specifications],list(VARIANTS),"Wrong incorrect implementation schedule")
    observations=[]
    for index,(row,case) in enumerate(zip(rows,specifications,strict=True)):
        same(row["variant"],case["variant"],"Incorrect implementation order differs")
        for key in ("source","build","observation"):
            same(identity(row[key]["path"]),row[key],"Changed incorrect implementation artifact")
        same(Path(row["source"]["path"]).read_bytes().hex(),
             variant_source(case["variant"]).hex(),"Incorrect source differs from the frozen source-evaluation bytes")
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
    families=Counter();by_export=Counter();categories=Counter();alignment_counts=Counter();returns=Counter()
    admitted=entries=upper=changed=allocations=0
    for row in rows:
        families[row["family"]]+=1;by_export[row["export"]]+=1;categories[row["classification"]]+=1
        admitted+=row["model"]["original_entries"];entries+=row["linux"]["original_entries"]
        upper+=row["linux"]["observation_upper_word"];returns[str(row["hia"]["result"])]+=1
        changed+=int(row["hia"]["roots_after"]!=row["roots"])
        before=row["hia"]["buffers"]["before"];allocations+=2*len(before)
        for name,root in before.items():alignment_counts[row["export"]+"/"+name+"/"+str(root["alignment"])]+=1
    return dict(calls=len(rows),admitted_calls=admitted,refused_calls=len(rows)-admitted,
                original_entries=entries,fixed_zero_upper_word_sum=upper,changed_calls=changed,
                actual_allocations=allocations,by_export=dict(by_export),families=dict(families),
                classifications=dict(categories),returns=dict(returns),actual_alignments=dict(alignment_counts))

def verify_ordinary_records(stream,events):
    rows=[];seen=set()
    for index,case in enumerate(ordinary_cases()):
        line=stream.readline();native.require(bool(line),"Missing ordinary observation")
        row=strict(line);verify_observation(row,index,case)
        native.require(case["id"] not in seen,"Duplicate ordinary ID");seen.add(case["id"])
        verify_triplet_events(events,"ordinary",index,case,row);rows.append(row)
    same(stream.read(),"","Extra ordinary observations")
    summary=ordinary_summary(rows)
    same(summary["calls"],ORDINARY_COUNT,"Complete original ordinary schedule changed")
    same(summary["by_export"],{EXPORT:ORDINARY_COUNT},"Original single-export schedule changed")
    same(summary["original_entries"],summary["admitted_calls"],"C entries differ from full raw admission")
    same(summary["fixed_zero_upper_word_sum"],0,"C upper observation word must remain zero")
    for name in ("source","result"):
        prefix=EXPORT+"/"+name+"/"
        seen_alignments={int(k[len(prefix):]) for k in summary["actual_alignments"] if k.startswith(prefix)}
        same(sorted(seen_alignments),list(range(8)),"Missing actual root alignments")
    return summary

def counts_summary(ordinary,control_rows,owned,protected):
    same(len(control_rows),3,"Incomplete wrong-template observations")
    correct=ordinary["calls"]+owned["calls"]+protected["calls"];total=correct+3
    entries=(ordinary["original_entries"]+owned["original_entries"]+protected["original_entries"]+
             sum(row["linux"]["original_entries"] for row in control_rows))
    upper=(ordinary["fixed_zero_upper_word_sum"]+owned["fixed_zero_upper_word_sum"]+
           protected["fixed_zero_upper_word_sum"]+sum(row["linux"]["observation_upper_word"] for row in control_rows))
    phase_sizes=(("ordinary",ordinary["calls"]),("raw-shape",owned["raw_shape_calls"]),
        ("geometry",owned["geometry_calls"]),("reuse",owned["reuse_calls"]),
        ("incorrect",3),("protected",protected["calls"]))
    phases={phase+"-"+kind:size for phase,size in phase_sizes for kind in ("HIA","wrapper","getter")}
    allocations=(ordinary["actual_allocations"]+owned["actual_allocations"]+protected["actual_allocations"]+
                 sum(2*len(row["hia"]["buffers"]["before"]) for row in control_rows))
    return dict(ordinary_calls=ordinary["calls"],raw_shape_calls=owned["raw_shape_calls"],
                geometry_calls=owned["geometry_calls"],reuse_calls=owned["reuse_calls"],
                subject_calls=correct,total_hia_calls=total,protected_calls=protected["calls"],
                incorrect_variant_calls=3,linux_wrapper_calls=total,linux_getter_calls=total,
                linux_original_algorithm_entries=entries,fixed_zero_upper_word_sum=upper,
                ordinary_summary=ordinary,owned_memory_summary=owned,protected_summary=protected,
                actual_native_entry_calls=3*total,actual_call_events=6*total,
                between_call_update_events=owned["between_call_update_events"],
                actual_allocations=allocations,phase_counts=phases)

def verify_report(report):
    same(report["schema"],SCHEMA,"Wrong schema");same(report["status"],"PASS","Incomplete native campaign")
    same(report["scope"],SCOPE,"Native scope changed")
    same(report["literal_checks"],literal_checks(),"Literal checks changed")
    abi=contract();output=Path(report["output"])
    same(abi["exports"],abi_exports(),"Wrong scalar/view ABI")
    verify_inputs(report);same(identity(report["python"]["path"]),report["python"],"Python identity changed")
    build=verify_build_reference(report["build_report"],abi["exports"],identity(SOURCE))
    native.verify_build(build);verify_load(report["loaded_subject"],build)
    verify_reference(report["linux_reference"]);verify_load(report["loaded_linux"],report["linux_reference"])
    for name in ("journal","call_events"):same(identity(report[name]["path"]),report[name],"Actual journal changed")
    with gzip.open(report["journal"]["path"],"rt",encoding="utf-8") as stream, \
         gzip.open(report["call_events"]["path"],"rt",encoding="utf-8") as events:
        ordinary=verify_ordinary_records(stream,events)
        owned=memory.verify_owned(sys.modules[__name__],report["owned_memory"],events)
        cases,controls=verify_controls(report["controls"],abi["exports"])
        for index,(case,row) in enumerate(zip(cases,controls,strict=True)):
            verify_triplet_events(events,"incorrect",index,case,row)
        same(events.read(),"","Extra actual call events")
    protected=memory.verify_protected(sys.modules[__name__],report["protected"],build,report["linux_reference"])
    summary=counts_summary(ordinary,controls,owned,protected)
    for name,value in summary.items():same(report[name],value,"Native summary changed: "+name)
    same(report["phase_counts_observed"],summary["phase_counts"],"Actual phase counts differ")
    same(report["correct_build_reused"],True,"Correct build must be explicitly reused")
    same(report["artifacts"],artifacts(output),"Complete native artifact inventory changed")
    return dict(status="PASS",saved_ordinary_calls=ordinary["calls"],saved_raw_shape_calls=owned["raw_shape_calls"],
                saved_geometry_calls=owned["geometry_calls"],saved_reuse_calls=owned["reuse_calls"],
                saved_protected_calls=protected["calls"],saved_incorrect_calls=3,
                saved_total_hia_calls=summary["total_hia_calls"],
                saved_linux_wrapper_calls=summary["linux_wrapper_calls"],
                saved_linux_getter_calls=summary["linux_getter_calls"],
                saved_original_algorithm_entries=summary["linux_original_algorithm_entries"],
                saved_fixed_zero_upper_word_sum=summary["fixed_zero_upper_word_sum"],
                saved_actual_native_entry_calls=summary["actual_native_entry_calls"],
                saved_actual_call_events=summary["actual_call_events"],
                saved_between_call_update_events=summary["between_call_update_events"],
                saved_actual_allocations=summary["actual_allocations"],
                static_builds_recomputed=4,static_export_paths_recomputed=4,
                original_C_dependency_files=REFERENCE_FILE_COUNT,
                new_subject_calls=0,new_linux_wrapper_calls=0,new_linux_getter_calls=0,
                new_compiler_calls=0,new_library_loads=0,new_target_child_processes=0)

def campaign(args):
    output=args.output.resolve();output.mkdir(parents=True,exist_ok=False);counts=Counter()
    report=dict(schema=SCHEMA,status="FAIL",output=str(output),scope=SCOPE,
                python=identity(sys.executable),correct_build_reused=True)
    try:
        abi=contract();same(abi["exports"],abi_exports(),"Wrong view ABI")
        report["literal_checks"]=literal_checks()
        build_path=args.build_report.resolve();build=strict(build_path.read_bytes())
        same(build["source"],identity(SOURCE),"Wrong existing source")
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
            for index,case in enumerate(ordinary_cases()):
                hia,linux=call_triplet(loaded,oracle,c_address,c_text,events,counts,"ordinary",index,case,index)
                row=dict(index=index,**public_case(case),model=model(case),hia=hia,linux=linux)
                stream.write(encoded(row)+"\n");stream.flush()
                verify_observation(row,index,case);ordinary_rows.append(row)
            report["owned_memory"]=memory.owned_campaign(sys.modules[__name__],loaded,oracle,c_address,c_text,
                                                         output/"owned-memory",events,counts)
            report["controls"]=controls(output,args,abi["exports"],oracle,c_address,c_text,events,counts)
        report["protected"]=memory.protected_campaign(sys.modules[__name__],loaded,oracle,c_address,c_text,
                                                       output/"protected",build,reference)
        for record in report["protected"]["records"]:
            child=strict(Path(record["child"]["path"]).read_bytes());counts.update(child["phase_counts"])
        control_rows=[strict(Path(row["observation"]["path"]).read_bytes()) for row in report["controls"]]
        # Re-read the actual sequential streams, including the observed reuse updates.
        with gzip.open(journal,"rt",encoding="utf-8") as stream, \
             gzip.open(event_path,"rt",encoding="utf-8") as events:
            ordinary=verify_ordinary_records(stream,events)
            owned=memory.verify_owned(sys.modules[__name__],report["owned_memory"],events)
        protected=report["protected"]["summary"]
        summary=counts_summary(ordinary,control_rows,owned,protected)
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
    report=native.build(args.output,SOURCE,abi["exports"],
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
