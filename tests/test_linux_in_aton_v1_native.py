#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify bounded readonly in_aton against exact original Linux C; preserve complete evidence."""
from __future__ import annotations
import argparse,ast
from collections import Counter
import ctypes as C
import gzip,hashlib,json
from pathlib import Path
import shutil,struct,subprocess,sys
if sys.flags.optimize or not __debug__:raise SystemExit("Assertions are required")
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tests"),str(ROOT/"tools")]
import linux_in_aton_v1_cases as catalog
import hia_primitives_native as native
import linux_in_aton_v1_memory as memory
SCHEMA="heptakernel.linux-in-aton-native.v1"
SOURCE=ROOT/"src/linux_in_aton_v1.hepta"
ABI=ROOT/"compatibility/native-linux-in-aton-v1-abi.json"
LOCK=ROOT/"compatibility/native-linux-in-aton-v1-linux-source-lock.json"
HOST_LOCK=ROOT/"compatibility/native-linux-in-aton-v1-host-reference-lock.json"
CHECKER=ROOT/"tools/check_linux_in_aton_v1_host_reference.py"
REF=ROOT/"tests/linux_reference/in_aton_v1_locked"
SHIM=ROOT/"tests/linux_reference/in_aton_v1_shim"
REGIONS=ROOT/"tests/linux_reference/in_aton_v1_regions"
WRAPPER=ROOT/"tests/linux_reference/in_aton_v1.c"
HOST_DOC=ROOT/"docs/native-linux-in-aton-v1-host-reference.md"
INCORRECT=ROOT/"tests/fixtures/linux_in_aton_v1/native-incorrect"
SOURCE_COMMIT="1ef759a5c5ca1184709bf79cd417bb8c37d4b401"
C_SOURCE_COMMIT="a355ed2c0f7ae75e21f5149b9721c44bd1938729"
LINUX_COMMIT="7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
SOURCE_SHA256="c08fa35d4b07002e675f96bd85f50c93abef4c159a85096ec9aaf8cab5aec35a"
ABI_SHA256="e076cbe8a4542ac14a36dac5be01d18003bb4aac964c20492134bd0e963771b8"
SOURCE_LOCK_SHA256="786f48cc31f924049e562aa40bd3f2e7b57975dee9183b0d9b35b5fac309b65f"
HOST_LOCK_SHA256="df6f1c559b02032087e932dc197a6602a976155bd575c78e5626e28bba758c05"
REFERENCE_CHECK_SHA256="d724cae5836ee5213485d02b69888605f42adb9427eecadd370f5b958aeac7da"
EXPORT="native_linux_in_aton_v1"
EXPORTS=(EXPORT,)
ORACLE_MAP={EXPORT:"reference_linux_in_aton_v1"}
GETTER_EXPORT="reference_linux_in_aton_observations_v1"
ORACLE_NAMES=(ORACLE_MAP[EXPORT],GETTER_EXPORT)
VARIANTS=("newline-not-separator","truncate-group-to-octet","unsigned-plain-char")
VARIANT_PINS={
 "newline-not-separator":(4203,"b7d40dcb76a38cec65fb3587ee65901470b921038a79648aca93f73e6730d529"),
 "truncate-group-to-octet":(4196,"71264040570ed467d1cbec756705594bd00240b071126bb823f6e4c333129e3f"),
 "unsigned-plain-char":(4201,"d36fac7c2375d7de6ca1e811d56a43a25df3ed197fa8ee5fa5530cf4ef33d1b6")}
SOURCE_ORDINARY_COUNT=1102
SHAPE_COUNT=3
ORDINARY_COUNT=SOURCE_ORDINARY_COUNT+SHAPE_COUNT
CASE_FIELDS=("id","family","export","source_hex","source_length","source_offset")
MASK64=(1<<64)-1
MASK32=(1<<32)-1
INT64_MAX=(1<<63)-1
BAD_SHAPE=(1<<64)-256
GUARD_BYTES=32
REFERENCE_ENV={"PATH":"/usr/bin:/bin","LC_ALL":"C"}
DEPENDENCY_TARGET="heptakernel-in-aton-reference"
REFERENCE_FLAGS=["-std=gnu11","-O2","-fPIC","-shared","-ffreestanding","-fno-builtin",
 "-fno-stack-protector","-fno-inline","-fvisibility=hidden","-fsigned-char","-nostdinc",
 "-nostdlib","-Wl,--no-undefined","-Wl,-z,noexecstack","-Wl,--build-id=none","-MD"]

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


SCOPE=dict(logical_parameters={EXPORT:[6]},physical_argument_words={EXPORT:2},
 ordinary_allocations_per_triplet={EXPORT:2},guard_minimum_bytes_per_side=GUARD_BYTES,
 allocation_extra_alignment_bytes=7,requested_actual_ABI_alignments=list(range(8)),
 complete_enclosing_roots_observed=True,complete_raw_u64_view_lengths_retained=True,
 view_offsets_distinct_from_root_geometry=True,source_roots_readonly=True,
 accepted_owned_view_lengths_fully_resident=True,view_length_minimum=0,view_length_maximum=INT64_MAX,
 empty_view_refused_without_data_access=True,
 extent_above_INT64_MAX_refused_before_data_access=True,
 required_bytes_admission_only=True,no_whole_view_NUL_prescan=True,
 fourth_separator_requires_no_following_byte=True,
 resident_NUL_reused_for_remaining_groups=True,
 original_signed_plain_char=True,unsigned_group_arithmetic_modulo_32=True,
 full_group_OR_without_octet_mask=True,original_result_zero_extended_u32=True,
 individual_machine_loads_or_stores_observed=False,
 complete_loaded_HIA_and_C_text_before_after=True,
 original_same_allocation_calls=4,caller_input_update_events=2,
 protected_boundary_campaign="ordinary host mappings in isolated fork children",
 protected_inaccessible_cases="Explicit raw ABI shape/empty no-access probes; inaccessible bytes are not claimed observed.",
 wrapper_entry_counter_observed=True,wrapper_entry_counter_volatile=True,
 original_inlining_disabled=True,upper_word_is_fixed_zero=True,warning_request_counter_present=False,
 serial_wrapper_getter_pairing=True,counter_thread_safety_claimed=False,
 actual_C_dependency_files=9,compiled_whole_original_units=(),
 compiled_original_regions=("compiler-bswap-config","swab32","cpu-to-be32","triple-htonl","htonl",
                            "in-aton-declaration","in-aton"),
 complete_region_parent_originals_retained=True,whole_original_headers_compiled=False,
 whole_utils_translation_unit_compiled=False,CONFIG_ARCH_USE_BUILTIN_BSWAP=1,
 original_C_userspace_only=True,original_kernel_tests_executed=False,
 frozen_incorrect_sources_reused_without_author_execution=True,
 source_interpreter_reexecuted=False,
 ordinary_catalog_preserved_without_deduplication=True,main_prose_is_runtime_input=False,
 guest_calls=0,default_runtime_adopted=False,physical_memory_operations=False,
 networking_stack_qualified=False,full_linux_acceptance="HOLD")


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
    same(native.sha(SOURCE.read_bytes()),SOURCE_SHA256,"Published HIA source differs")
    same(native.sha(ABI.read_bytes()),ABI_SHA256,"Published ABI differs")
    same(native.sha(LOCK.read_bytes()),SOURCE_LOCK_SHA256,"Published original source lock differs")
    abi=strict(ABI.read_bytes())
    same(abi["source_sha256"],SOURCE_SHA256,"ABI source binding differs")
    same(abi["exports"],abi_exports(),"Readonly ABI differs")
    same(abi["register_words"],{EXPORT:2},"Physical ABI word count differs")
    same(abi["unchanged_native_stack_budget"],65536,"Native stack policy differs")
    return abi

def frozen_source(variant):
    native.require(variant in VARIANTS,"Unknown frozen incorrect source")
    path=INCORRECT/(variant+".hepta");raw=path.read_bytes()
    size,sha=VARIANT_PINS[variant]
    same((len(raw),native.sha(raw)),(size,sha),"Original frozen incorrect source differs")
    return raw

def literal_checks():
    return catalog.literal_checks()

def properties():
    return dict(source_catalog_rows=SOURCE_ORDINARY_COUNT,
                distinct_raw_invalid_extents=SHAPE_COUNT,
                preserved_same_allocation_calls=4,preserved_caller_updates=2,
                frozen_source_commit=SOURCE_COMMIT,C_source_commit=C_SOURCE_COMMIT,
                author_executions=0,source_interpreter_executions=0)

def exact_u64(value,message):
    native.require(type(value) is int and 0<=value<=MASK64,message)
    return value

def exact_hex(value,message):
    native.require(type(value) is str,message)
    try:raw=bytes.fromhex(value)
    except ValueError as error:raise ValueError(message) from error
    same(raw.hex(),value,message)
    return raw

def inputs():
    paths={Path(__file__).resolve(),Path(catalog.__file__).resolve(),Path(memory.__file__).resolve(),
        SOURCE,ABI,LOCK,HOST_LOCK,CHECKER,WRAPPER,HOST_DOC,
        ROOT/"tools/author_linux_in_aton_v1.py",
        ROOT/"tests/linux_in_aton_v1_source_eval.py",
        ROOT/"tests/replay_linux_in_aton_v1.py",ROOT/"tools/linux_in_aton_v1.mk",
        ROOT/"compatibility/disk-init-boot-stack-abi.json",
        ROOT/"compatibility/hia-view-prelink24-lock.json",ROOT/"src/hia_view_prelink24.hepta"}
    paths.update(ROOT/name for name in QUALIFICATION_INPUTS+HELPER_MODULES)
    host=strict(HOST_LOCK.read_bytes())
    same(native.sha(HOST_LOCK.read_bytes()),HOST_LOCK_SHA256,"Frozen C R2 lock differs")
    same(native.sha(CHECKER.read_bytes()),REFERENCE_CHECK_SHA256,"Frozen source checker differs")
    for group in (host["source_module"]["required_files"],host["files"],host["compiled_regions"],host["host_shims"]):
        paths.update(ROOT/item["local_path"] for item in group)
    paths.update(INCORRECT/(variant+".hepta") for variant in VARIANTS)
    paths.update((ROOT/"compatibility").glob("hia*-lock.json"))
    for path in paths:native.require(path.is_file(),"Required source input missing: "+str(path))
    pending=[p for p in paths if p.suffix==".py"];visited=set()
    while pending:
        path=pending.pop()
        if path in visited:continue
        visited.add(path);names=[]
        for node in ast.walk(ast.parse(path.read_text())):
            if isinstance(node,ast.Import):names.extend(a.name.split(".")[0] for a in node.names)
            elif isinstance(node,ast.ImportFrom) and node.module:names.append(node.module.split(".")[0])
        for name in names:
            for folder in (ROOT/"tests",ROOT/"tools"):
                candidate=folder/(name+".py")
                if candidate.is_file() and candidate not in visited:
                    paths.add(candidate);pending.append(candidate)
    return {str(p.resolve().relative_to(ROOT)):identity(p) for p in sorted(paths)}

def abi_exports():
    return {EXPORT:dict(parameters=[6],effects=10)}

def make_case(label,family,source,source_length=None,source_offset=0):
    native.require(type(source) is bytes,"Complete source root bytes required")
    if source_length is None:source_length=len(source)-source_offset
    return dict(id=label,family=family,export=EXPORT,source_hex=source.hex(),
                source_length=source_length,source_offset=source_offset)

def adapt_catalog(row,family):
    native.require(set(row["roots"])=={"source"} and row["scalars"]=={},"Frozen source case ABI differs")
    source=exact_hex(row["roots"]["source"],"Frozen source bytes required")
    lengths=row.get("declared_lengths",{"source":len(source)})
    same(sorted(lengths),["source"],"Frozen declared-length map differs")
    return make_case(row["id"],family,source,lengths["source"])

def ordinary_cases():
    original=list(catalog.ordinary_cases());shape=list(catalog.invalid_shape_cases())
    same((len(original),len(shape)),(SOURCE_ORDINARY_COUNT,SHAPE_COUNT),"Frozen catalog count differs")
    rows=[adapt_catalog(row,"catalog") for row in original]
    rows.extend(adapt_catalog(row,"invalid-shape") for row in shape)
    same(len({row["id"] for row in rows}),ORDINARY_COUNT,"Duplicate frozen case IDs")
    return rows

def control_cases():
    result=[]
    for row in catalog.controls():
        case=adapt_catalog(row,"incorrect")
        case.update(variant=row["variant"],wrong_return_code=row["wrong_return_code"])
        result.append(case)
    same([row["variant"] for row in result],list(VARIANTS),"Frozen incorrect schedule differs")
    return result

def case_inputs(case):
    same(case["export"],EXPORT,"Unknown in_aton export")
    raw=exact_hex(case["source_hex"],"Complete source enclosing-root hex required")
    exact_u64(case["source_length"],"Complete source extent must be u64")
    offset=case["source_offset"]
    native.require(type(offset) is int and 0<=offset<=len(raw),"View base outside enclosing root")
    return raw

def classification(case):
    raw=case_inputs(case);length=case["source_length"];offset=case["source_offset"]
    if length>INT64_MAX:return "refused-shape"
    native.require(length<=len(raw)-offset,"Shape-admitted complete extent is not resident")
    if length==0:return "refused-empty"
    span=raw[offset:offset+length];position=0
    for group in range(4):
        while True:
            if position==length:return "refused-required-byte"
            byte=span[position]
            if byte==0:return "admitted-NUL"
            position+=1
            if byte in (10,46):break
    return "admitted-four-separators"

def public_case(case,control=False):
    fields=set(CASE_FIELDS)|({"variant","wrong_return_code"} if control else set())
    native.require(type(case) is dict and set(case)==fields,"Unexpected in_aton case fields")
    native.require(type(case["id"]) is str and type(case["family"]) is str,"Case labels must be text")
    case_inputs(case)
    if control:
        native.require(case["variant"] in VARIANTS,"Wrong incorrect implementation label")
        exact_u64(case["wrong_return_code"],"Exact incorrect return required")
    return dict(case,oracle_entry=ORACLE_MAP[EXPORT],classification=classification(case))

def model(case):
    public_case(case,"variant" in case)
    raw=case_inputs(case);offset=case["source_offset"];length=case["source_length"]
    span=raw[offset:offset+length]
    expected=catalog.model({"source":span.hex()},{},{"source":length})
    same(sorted(expected),["return_code","roots_after"],"Independent model field set differs")
    exact_u64(expected["return_code"],"Exact independent result required")
    same(expected["roots_after"],{"source":span.hex()},"Readonly independent model changed source")
    admitted=classification(case).startswith("admitted-")
    if admitted:native.require(expected["return_code"]<=MASK32,"Admitted result must zero-extend u32")
    else:same(expected["return_code"],BAD_SHAPE,"Bounded refusal differs")
    return dict(return_code=expected["return_code"],source_after_hex=raw.hex(),original_entries=int(admitted))


def linux_observation(observation,word):
    exact_u64(word,"Exact original observation word required")
    return dict(**observation,observations=word,original_entries=word&MASK32,
                observation_upper_word=word>>32)



def guard_pattern(role,side,length):
    native.require(role in ("hia-source","linux-source") and side in ("left","right") and
                   GUARD_BYTES<=length<=GUARD_BYTES+7,"Invalid guard description")
    seed=hashlib.sha256(("in_aton-v1/"+role+"/"+side).encode("ascii")).digest()
    return (seed*2)[:length]

def alignment_pair(index):
    native.require(type(index) is int and index>=0,"Invalid call index")
    return index%8,0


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
    raw=case_inputs(case);alignment=alignment_pair(index)[0]
    return dict(source=OwnedBuffer(raw,side+"-source",(alignment-case["source_offset"])%8))

def pair_snapshot(pair):
    same(sorted(pair),["source"],"One actual source root is required")
    return {name:value.snapshot() for name,value in pair.items()}


def root_hex(snapshot):
    raw=exact_hex(snapshot["bytes_hex"],"Complete observed allocation hex required")
    begin=snapshot["root_offset"];size=snapshot["root_bytes"]
    native.require(type(begin) is int and type(size) is int and 0<=begin<=len(raw) and
                   0<=size<=len(raw)-begin,"Observed root outside allocation")
    return raw[begin:begin+size].hex()



def physical_arguments(case,before):
    same(sorted(before),["source"],"Physical source roots differ")
    args=[before["source"]["root_address"]+case["source_offset"],case["source_length"]]
    for value in args:exact_u64(value,"Exact physical argument required")
    return args

def verify_memory(observation,case,index,side,source_after_hex):
    native.require(type(observation) is dict and set(observation)=={"before","after"},"Unexpected memory observation")
    raw=case_inputs(case);final=exact_hex(source_after_hex,"Complete source postimage required")
    same(final.hex(),raw.hex(),"Readonly source must remain unchanged")
    same(sorted(observation["before"]),["source"],"Missing or fabricated source root")
    address=observation["before"]["source"]["address"]
    alignment=(alignment_pair(index)[0]-case["source_offset"])%8
    before=dict(source=snapshot_value(address,raw,side+"-source",alignment,raw))
    after=dict(source=snapshot_value(address,raw,side+"-source",alignment,final))
    same(observation,dict(before=before,after=after),"Complete source/root/guard/allocation differs")
    args=physical_arguments(case,before)
    same(args[0]%8,alignment_pair(index)[0],"Actual ABI alignment differs")
    return args

def verify_disjoint(hia,linux):
    spans=[]
    for value in (hia,linux):
        same(sorted(value["buffers"]["before"]),["source"],"Exactly one source allocation required")
        row=value["buffers"]["before"]["source"]
        spans.append((row["address"],row["address"]+row["allocation_bytes"]))
    spans.sort()
    native.require(spans[0][1]<=spans[1][0],"Actual HIA and original-C allocations overlap")

def verify_target(observation,case,index,side,result,source_after_hex):
    native.require(type(observation) is dict and set(observation)=={"result","source_after_hex","buffers"},
                   "Unexpected readonly target observation")
    exact_u64(observation["result"],"Exact target result required")
    same(observation["result"],result,"Target return differs")
    same(observation["source_after_hex"],source_after_hex,"Complete readonly root differs")
    return verify_memory(observation["buffers"],case,index,side,source_after_hex)

def verify_observation(row,index,case,buffer_index=None):
    if buffer_index is None:buffer_index=index
    expected=model(case);public=public_case(case)
    same(sorted(row),sorted(set(public)|{"index","model","hia","linux"}),"Unexpected observation fields")
    same({k:row[k] for k in set(public)|{"index","model"}},
         dict(index=index,**public,model=expected),"Raw case/model/order differs")
    wanted=(expected["return_code"],expected["source_after_hex"])
    verify_target(row["hia"],case,buffer_index,"hia",*wanted)
    linux=row["linux"]
    same(sorted(linux),sorted({"result","source_after_hex","buffers","observations","original_entries","observation_upper_word"}),
         "Unexpected original C observation")
    base={k:linux[k] for k in ("result","source_after_hex","buffers")}
    verify_target(base,case,buffer_index,"linux",*wanted)
    same(linux,linux_observation(base,expected["original_entries"]),"Volatile entry marker differs")
    verify_disjoint(row["hia"],linux)
    return expected



def reference_files():
    same(native.sha(HOST_LOCK.read_bytes()),HOST_LOCK_SHA256,"Frozen C R2 lock differs")
    same(native.sha(CHECKER.read_bytes()),REFERENCE_CHECK_SHA256,"Frozen source-checker source differs")
    host=strict(HOST_LOCK.read_bytes())
    same(host["repository"],"gregkh/linux","Original repository differs")
    same(host["commit"],LINUX_COMMIT,"Original commit differs")
    same(host["source_module"]["commit"],SOURCE_COMMIT,"Published source commit differs")
    same(host["required_compiler_flags"],REFERENCE_FLAGS,"Actual required C flags differ")
    same(host["required_depfile_options"],["-MF","<actual-depfile-path>"],"Actual depfile contract differs")
    same(host["required_public_exports"],list(ORACLE_NAMES),"C export contract differs")
    same(host["required_undefined_symbols"],[],"C imports are forbidden")
    same(host["compiled_originals"],[],"No whole original translation unit is compiled")
    same(host["view_contract"]["counter_volatile"],True,"Original entry counter is not volatile")
    same(host["view_contract"]["original_function_inlining_allowed"],False,"Original function may be inlined")
    def pinned(item):
        name=item["local_path"];path=Path(name)
        native.require(not path.is_absolute() and ".." not in path.parts,"Invalid reference path")
        raw=(ROOT/path).read_bytes()
        same(len(raw),item["bytes"],"Reference input length differs")
        same(native.sha(raw),item["sha256"],"Reference input SHA differs")
        same(hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest(),item["git_blob"],
             "Reference Git identity differs")
        return raw
    for item in host["source_module"]["required_files"]:pinned(item)
    pinned(host["source_lock"])
    parents={item["upstream_path"]:pinned(item) for item in host["files"]}
    same(len(parents),10,"Complete parent inventory differs")
    files={}
    for item in host["compiled_regions"]:
        raw=pinned(item);start=item["byte_offset"]
        native.require(type(start) is int and start>=0,"Invalid compiled region offset")
        same(parents[item["upstream_path"]][start:start+len(raw)].hex(),raw.hex(),
             "Region is not exact complete original content")
        files[item["local_path"]]=raw
    same(len(files),7,"Exactly seven retained original regions required")
    for item in host["host_shims"]:files[item["local_path"]]=pinned(item)
    files[host["host_wrapper"]["local_path"]]=pinned(host["host_wrapper"])
    same(len(files),9,"Exactly nine retained C compilation inputs required")
    same(sorted(files),sorted(host["required_actual_C_dependency_files"]),"C dependency membership differs")
    wrapper=files[host["host_wrapper"]["local_path"]]
    native.require(b"static volatile __u32 in_aton_v1_original_entries;\n" in wrapper,
                   "Observable entry declaration differs")
    native.require(b"return (__u64)in_aton((const char *)source);\n" in wrapper,
                   "Original C return path differs")
    return files

def reference_argv(compiler,output):
    return [str(compiler),*REFERENCE_FLAGS,"-MF",str(output/"oracle.d"),"-MT",DEPENDENCY_TARGET,
            "-o",str(output/"linux-in-aton.so"),str(output/WRAPPER.relative_to(ROOT))]

def bind_reference(library):
    function=getattr(library,ORACLE_MAP[EXPORT])
    function.argtypes=[C.c_void_p,C.c_uint64];function.restype=C.c_uint64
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
    same(resolved,expected,"Actual C dependency set differs from the 9 retained inputs")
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
    receipt=dict(schema="heptakernel.linux-in-aton-host-oracle.v1",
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
    path=output/"linux-in-aton.so";parsed=inspect_reference(path)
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
    return dict(result=result,source_after_hex=root_hex(after["source"]),buffers=dict(before=before,after=after))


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
    same(pair_snapshot(linux_pair),original["buffers"]["after"],"Getter changed readonly source storage")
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
    wrong=(case["wrong_return_code"],case["source_hex"])
    wanted=(correct["return_code"],correct["source_after_hex"])
    native.require(wrong!=wanted and correct["original_entries"]==1,"Incorrect source lacks an admitted witness")
    same(sorted(row),sorted(set(public)|{"index","model","hia","linux","discrepancy_detected"}),
         "Unexpected incorrect observation fields")
    same({k:row[k] for k in set(public)|{"index","model","discrepancy_detected"}},
         dict(index=index,**public,model=correct,discrepancy_detected=True),"Incorrect metadata/model differs")
    verify_target(row["hia"],case,ORDINARY_COUNT+index,"hia",*wrong)
    linux=row["linux"]
    same(sorted(linux),sorted({"result","source_after_hex","buffers","observations","original_entries","observation_upper_word"}),
         "Unexpected incorrect-witness original C observation")
    base={k:linux[k] for k in ("result","source_after_hex","buffers")}
    verify_target(base,case,ORDINARY_COUNT+index,"linux",*wanted)
    same(linux,linux_observation(base,1),"Incorrect witness must enter the correct original once")
    verify_disjoint(row["hia"],linux)
    return wrong

def controls(output,args,exports,reference,c_address,c_text,events,counts):
    result=[]
    for index,case in enumerate(control_cases()):
        variant=case["variant"];directory=output/"controls"/variant
        directory.mkdir(parents=True,exist_ok=False)
        source=directory/"incorrect.hepta"
        with source.open("xb") as stream:stream.write(frozen_source(variant))
        build=native.build(directory/"build",source,exports,args.core_compiler,args.disjoint_compiler_dir)
        loaded=native.Loaded(build);record=load_record(loaded,directory,"hia")
        hia,linux=call_triplet(loaded,reference,c_address,c_text,events,counts,"incorrect",index,case,ORDINARY_COUNT+index)
        row=dict(index=index,**public_case(case,True),model=model(case),hia=hia,linux=linux,
                 discrepancy_detected=(hia["result"],hia["source_after_hex"])!=(linux["result"],linux["source_after_hex"]))
        observation=directory/"observation.json";saved(observation,row)
        verify_control_observation(row,index,case);finish_load(loaded,record,directory,"hia")
        result.append(dict(variant=variant,source=identity(source),build=identity(directory/"build/report.json"),
                           loaded=record,observation=identity(observation)))
    return result

def verify_controls(rows,exports):
    specs=control_cases();same(len(rows),3,"Incorrect implementation count differs");observations=[]
    for index,(row,case) in enumerate(zip(rows,specs,strict=True)):
        same(row["variant"],case["variant"],"Incorrect implementation order differs")
        for key in ("source","build","observation"):
            same(identity(row[key]["path"]),row[key],"Changed incorrect artifact")
        same(Path(row["source"]["path"]).read_bytes().hex(),frozen_source(case["variant"]).hex(),
             "Incorrect source differs from original saved source")
        build=verify_build_reference(row["build"],exports,row["source"])
        native.verify_build(build);verify_load(row["loaded"],build)
        observed=strict(Path(row["observation"]["path"]).read_bytes())
        verify_control_observation(observed,index,case);observations.append(observed)
    return specs,observations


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
    families=Counter();categories=Counter();alignments=Counter();returns=Counter();tuples=set()
    entries=upper=changed=0
    for row in rows:
        families[row["family"]]+=1;categories[row["classification"]]+=1
        entries+=row["linux"]["original_entries"];upper+=row["linux"]["observation_upper_word"]
        changed+=int(row["hia"]["source_after_hex"]!=row["source_hex"])
        pointer=physical_arguments(row,row["hia"]["buffers"]["before"])[0]
        alignments[str(pointer%8)]+=1;returns[str(row["hia"]["result"])]+=1
        tuples.add(tuple(row[name] for name in CASE_FIELDS if name not in ("id","family")))
    return dict(calls=len(rows),source_catalog_calls=families["catalog"],logical_invalid_shape_calls=families["invalid-shape"],
        admitted_calls=sum(row["model"]["original_entries"] for row in rows),
        refused_calls=sum(1-row["model"]["original_entries"] for row in rows),
        families=dict(families),classifications=dict(categories),observed_ABI_alignments=dict(alignments),
        returns=dict(returns),original_entries=entries,fixed_zero_upper_word_sum=upper,
        changed_source_roots=changed,independent_guarded_allocations=2*len(rows),
        unique_complete_argument_tuples=len(tuples),repeated_complete_argument_tuple_calls=len(rows)-len(tuples),
        complete_catalog_order_and_multiplicity_preserved=True)

def verify_ordinary_records(stream,events):
    rows=[];seen=set()
    for index,case in enumerate(ordinary_cases()):
        line=stream.readline();native.require(bool(line),"Missing ordinary observation")
        row=strict(line);verify_observation(row,index,case)
        native.require(case["id"] not in seen,"Duplicate case ID");seen.add(case["id"])
        verify_triplet_events(events,"ordinary",index,case,row);rows.append(row)
    same(stream.read(),"","Trailing ordinary observations")
    summary=ordinary_summary(rows)
    same(summary["calls"],ORDINARY_COUNT,"Incomplete frozen ordinary/shape schedule")
    same(summary["source_catalog_calls"],SOURCE_ORDINARY_COUNT,"Frozen ordinary source rows differ")
    same(summary["logical_invalid_shape_calls"],SHAPE_COUNT,"Raw invalid extent count differs")
    same(summary["classifications"],dict(Counter(classification(case) for case in ordinary_cases())),
         "Independent admission schedule differs")
    same(summary["original_entries"],summary["admitted_calls"],"Original entries differ from admission")
    same(summary["fixed_zero_upper_word_sum"],0,"Reference upper word is not fixed zero")
    same(summary["changed_source_roots"],0,"Readonly source changed")
    same(sorted(map(int,summary["observed_ABI_alignments"])),list(range(8)),"Incomplete actual ABI alignments")
    return summary

def counts_summary(ordinary,control_rows,owned,protected):
    same(len(control_rows),3,"Incomplete incorrect observations")
    same((owned["reuse_calls"],owned["between_call_update_events"]),(4,2),"Original reused schedule differs")
    correct=ordinary["calls"]+owned["calls"]+protected["calls"];total=correct+len(control_rows)
    entries=ordinary["original_entries"]+owned["original_entries"]+protected["original_entries"]+sum(
        row["linux"]["original_entries"] for row in control_rows)
    upper=ordinary["fixed_zero_upper_word_sum"]+owned["fixed_zero_upper_word_sum"]+protected["fixed_zero_upper_word_sum"]+sum(
        row["linux"]["observation_upper_word"] for row in control_rows)
    same(upper,0,"Original getter upper words must remain fixed zero")
    phases={phase+"-"+kind:count for phase,count in (
        ("ordinary",ordinary["calls"]),("geometry",owned["geometry_calls"]),("reuse",owned["reuse_calls"]),
        ("incorrect",len(control_rows)),("protected",protected["calls"])) for kind in ("HIA","wrapper","getter")}
    allocations=ordinary["independent_guarded_allocations"]+owned["actual_allocations"]+protected["actual_allocations"]+2*len(control_rows)
    return dict(ordinary_calls=ordinary["calls"],source_catalog_calls=ordinary["source_catalog_calls"],
        logical_invalid_shape_calls=ordinary["logical_invalid_shape_calls"],
        geometry_calls=owned["geometry_calls"],reuse_calls=owned["reuse_calls"],subject_calls=correct,
        total_hia_calls=total,protected_calls=protected["calls"],incorrect_variant_calls=len(control_rows),
        linux_wrapper_calls=total,linux_getter_calls=total,linux_original_algorithm_entries=entries,
        fixed_zero_upper_word_sum=upper,ordinary_summary=ordinary,owned_memory_summary=owned,
        protected_summary=protected,actual_native_entry_calls=3*total,actual_call_events=6*total,
        between_call_update_events=owned["between_call_update_events"],
        independent_guarded_allocations=allocations,phase_counts=phases)


def verify_report(report):
    same(report["schema"],SCHEMA,"Wrong schema");same(report["status"],"PASS","Incomplete run")
    same(report["scope"],SCOPE,"Scope changed")
    same(report["literal_checks"],literal_checks(),"Literal checks changed")
    same(report["independent_properties"],properties(),"Independent model properties changed")
    abi=contract();output=Path(report["output"])
    same(abi["exports"],abi_exports(),"Wrong view ABI")
    verify_inputs(report);same(identity(report["python"]["path"]),report["python"],"Python changed")
    build=verify_build_reference(report["build_report"],abi["exports"],identity(SOURCE))
    native.verify_build(build);verify_load(report["loaded_subject"],build)
    verify_reference(report["linux_reference"]);verify_load(report["loaded_linux"],report["linux_reference"])
    for name in ("journal","call_events"):same(identity(report[name]["path"]),report[name],"Changed actual "+name)
    with gzip.open(report["journal"]["path"],"rt",encoding="utf-8") as stream, \
         gzip.open(report["call_events"]["path"],"rt",encoding="utf-8") as events:
        ordinary=verify_ordinary_records(stream,events)
        owned=memory.verify_owned(sys.modules[__name__],report["owned_memory"],events)
        specifications,observations=verify_controls(report["controls"],abi["exports"])
        for index,(case,row) in enumerate(zip(specifications,observations,strict=True)):
            verify_triplet_events(events,"incorrect",index,case,row)
        same(events.read(),"","Trailing actual call events")
    protected=memory.verify_protected(sys.modules[__name__],report["protected"],build,report["linux_reference"])
    summary=counts_summary(ordinary,observations,owned,protected)
    for name,value in summary.items():same(report[name],value,"Changed observation summary "+name)
    same(report["phase_counts_observed"],summary["phase_counts"],"Actual phase counts changed")
    same(report["correct_build_reused"],True,"Correct build must be explicitly reused")
    same(report["artifacts"],artifacts(output),"Artifact inventory changed")
    return dict(status="PASS",saved_ordinary_calls=ordinary["calls"],
                saved_geometry_calls=owned["geometry_calls"],saved_reuse_calls=owned["reuse_calls"],
                saved_original_same_allocation_calls=owned["reuse_calls"],
                saved_protected_calls=protected["calls"],saved_incorrect_calls=3,
                saved_total_hia_calls=summary["total_hia_calls"],
                saved_linux_wrapper_calls=summary["linux_wrapper_calls"],
                saved_linux_getter_calls=summary["linux_getter_calls"],
                saved_original_algorithm_entries=summary["linux_original_algorithm_entries"],
                saved_fixed_zero_upper_word_sum=summary["fixed_zero_upper_word_sum"],
                saved_actual_native_entry_calls=summary["actual_native_entry_calls"],
                saved_actual_call_events=summary["actual_call_events"],
                saved_between_call_update_events=summary["between_call_update_events"],
                saved_independent_guarded_allocations=summary["independent_guarded_allocations"],
                saved_source_catalog_calls=ordinary["source_catalog_calls"],
                saved_logical_invalid_shape_calls=ordinary["logical_invalid_shape_calls"],saved_classifications=ordinary["classifications"],
                static_builds_recomputed=4,static_export_paths_recomputed=4,original_C_dependency_files=9,
                new_subject_calls=0,new_linux_wrapper_calls=0,new_linux_getter_calls=0,
                new_compiler_calls=0,new_library_loads=0,new_target_child_processes=0)


def campaign(args):
    output=args.output.resolve();output.mkdir(parents=True,exist_ok=False);counts=Counter()
    report=dict(schema=SCHEMA,status="FAIL",output=str(output),scope=SCOPE,
                python=identity(sys.executable),correct_build_reused=True)
    try:
        abi=contract();same(abi["exports"],abi_exports(),"Wrong view ABI")
        report["literal_checks"]=literal_checks();report["independent_properties"]=properties()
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
