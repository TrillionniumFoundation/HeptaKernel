#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify bounded parse_option_str/next_arg HIA with complete original C and owned-root observations."""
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
import author_linux_cmdline_helpers_v1 as author
import linux_cmdline_helpers_v1_cases as catalog
import hia_primitives_native as native
import linux_cmdline_helpers_v1_memory as memory
SCHEMA="heptakernel.linux-cmdline-helpers-native.v1"
LOCK=ROOT/"compatibility/native-linux-cmdline-helpers-v1-linux-source-lock.json"
HOST_LOCK=ROOT/"compatibility/native-linux-cmdline-helpers-v1-host-reference-lock.json"
REF=ROOT/"tests/linux_reference/cmdline_helpers_v1_locked"
SHIM=ROOT/"tests/linux_reference/cmdline_helpers_v1_shim"
WRAPPER=ROOT/"tests/linux_reference/cmdline_helpers_v1.c"
VECTORS=ROOT/"tests/fixtures/linux_cmdline_helpers_v1/original-helper-test-vectors.json"
HOST_DOC=ROOT/"docs/native-linux-cmdline-helpers-v1-host-reference.md"
LINUX_COMMIT="7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
HOST_LOCK_SHA256="38a143a4850620999a0fd2fc63fd358c67a22bde12f2df3ab92e8c0b01d961d8"
PARSE="native_linux_parse_option_str_v1"
NEXT="native_linux_next_arg_v1"
EXPORTS=(PARSE,NEXT)
ORACLE_MAP={PARSE:"reference_linux_parse_option_str_v1",NEXT:"reference_linux_next_arg_v1"}
GETTER_EXPORT="reference_linux_cmdline_helpers_observations_v1"
ORACLE_NAMES=tuple(ORACLE_MAP.values())+(GETTER_EXPORT,)
VARIANTS=("prefix-boundary-dropped","nbsp-not-space","closing-quote-retained")
ORDINARY_COUNT=5264
CASE_FIELDS=("id","family","export","first_hex","second_hex","first_length","second_length","first_offset","second_offset")
INT64_MAX=(1<<63)-1
REFERENCE_ENV={"PATH":"/usr/bin:/bin","LC_ALL":"C"}
DEPENDENCY_TARGET="heptakernel-cmdline-helpers-reference"
REFERENCE_FLAGS=["-std=gnu11","-O2","-fno-strict-overflow","-fwrapv","-funsigned-char","-fno-builtin","-fno-strict-aliasing","-fno-tree-loop-distribute-patterns","-fno-stack-protector","-fvisibility=hidden","-ffunction-sections","-fdata-sections","-Werror=implicit-function-declaration","-nostdinc","-nostdlib","-shared","-fPIC","-Wl,--gc-sections","-Wl,--no-undefined","-Wl,-Bsymbolic","-Wl,--build-id=none","-Wl,-z,noexecstack"]
REFERENCE_SUFFIX=["-MD","-MF","{output}/oracle.d","-MT","heptakernel-cmdline-helpers-reference","-I{output}/include","-o","{output}/linux-cmdline-helpers.so","{output}/oracle.c"]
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
SCOPE=dict(logical_parameters={PARSE:[6,6],NEXT:[7,7]},
 physical_argument_words={PARSE:4,NEXT:4},ordinary_allocations_per_triplet={PARSE:4,NEXT:4},
 guard_minimum_bytes_per_side=GUARD_BYTES,allocation_extra_alignment_bytes=7,
 requested_actual_ABI_alignments=list(range(8)),complete_enclosing_roots_observed=True,
 complete_raw_u64_view_lengths_retained=True,view_offsets_distinct_from_root_geometry=True,
 guarded_live_disjoint_roots=True,intermediate_machine_memory_writes_observed=False,
 independent_model_ordered_stores_are_not_native_store_trace=True,
 parse_both_roots_readonly=True,next_both_roots_exclusive_mutable=True,
 accepted_owned_view_lengths_fully_resident=True,view_length_maximum=4096,
 parse_view_length_minimum=1,next_argument_length_minimum=1,next_result_length_minimum=16,
 strict_two_NUL_admission_for_parse=True,metadata_suffix_preserved=True,ignored_input_suffix_preserved=True,
 original_next_arg_mutates_actual_caller_root=True,original_pointer_offsets_computed_after_call=True,
 absent_value_is_U64MAX=True,present_empty_value_has_actual_offset=True,
 original_KUnit_sequences_are_data=True,original_KUnit_groups=3,original_KUnit_sequential_calls=7,
 extra_same_allocation_sequences=2,extra_same_allocation_calls=6,caller_input_update_events=4,
 protected_boundary_campaign="ordinary host mappings in isolated fork children",
 protected_inaccessible_cases="Explicit raw-ABI access-order probes; inaccessible guard bytes are not claimed observed.",
 wrapper_entry_counter_observed=True,upper_word_is_fixed_zero=True,warning_request_counter_present=False,
 serial_wrapper_getter_pairing=True,counter_thread_safety_claimed=False,
 original_entry_admission="Full shape then bounded first NUL in first view, and also second view for parse.",
 actual_C_dependency_files=30,
 compiled_whole_original_units=("lib/cmdline.c","lib/kstrtox.c","lib/ctype.c"),
 compiled_original_regions=("simple_strntoull","simple_strtoull","simple_strtoul","simple_strtol",
                            "strncmp","strlen","skip_spaces"),
 complete_region_parent_originals_retained=True,
 whole_vsprintf_translation_unit_compiled=False,whole_string_translation_unit_compiled=False,
 whole_string_helpers_translation_unit_compiled=False,
 generic_strlen_strncmp_selected=True,original_C_userspace_only=True,
 original_kernel_tests_executed=False,original_random_generator_calls=0,original_consumer_executed=False,
 ordinary_catalog_preserved_without_deduplication=True,
 main_prose_is_runtime_input=False,guest_calls=0,default_runtime_adopted=False,
 physical_memory_operations=False,kernel_warning_output_integrated=False,full_linux_acceptance="HOLD")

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
    return catalog.selfcheck()

def exact_u64(value,message):
    native.require(type(value) is int and 0<=value<=MASK64,message)
    return value

def inputs():
    paths={Path(__file__).resolve(),Path(author.__file__).resolve(),Path(catalog.__file__).resolve(),
           author.SOURCE,author.ABI,LOCK,HOST_LOCK,WRAPPER,VECTORS,HOST_DOC,
           ROOT/"tests/replay_linux_cmdline_helpers_v1.py",ROOT/"tools/linux_cmdline_helpers_v1.mk",
           ROOT/"tests/linux_cmdline_helpers_v1_memory.py",
           ROOT/"compatibility/disk-init-boot-stack-abi.json",
           ROOT/"compatibility/hia-view-prelink24-lock.json",
           ROOT/"src/hia_view_prelink.hepta",ROOT/"src/hia_view_prelink24.hepta"}
    paths.update(ROOT/name for name in QUALIFICATION_INPUTS+HELPER_MODULES)
    paths.update(Path(row["path"]) for row in author.fixed_inputs())
    paths.update(ROOT/row["local_path"] for row in author.PARENTS)
    host=strict(HOST_LOCK.read_bytes())
    same(native.sha(HOST_LOCK.read_bytes()),HOST_LOCK_SHA256,"Frozen host reference lock differs")
    paths.update(ROOT/row["local_path"] for row in host["compiler_semantics_sources"])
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
    return {PARSE:dict(parameters=[6,6],effects=10),NEXT:dict(parameters=[7,7],effects=14)}

def case_inputs(case):
    first=exact_hex(case["first_hex"],"Complete first enclosing root required")
    second=exact_hex(case["second_hex"],"Complete second enclosing root required")
    for name,data in (("first",first),("second",second)):
        exact_u64(case[name+"_length"],"Complete raw "+name+" length must be u64")
        offset=case[name+"_offset"]
        native.require(type(offset) is int and 0<=offset<=len(data),
                       "ABI view base lies outside complete enclosing root")
    return first,second

def classification(case):
    first,second=case_inputs(case)
    if not (1<=case["first_length"]<=4096 and
            (1 if case["export"]==PARSE else 16)<=case["second_length"]<=4096):
        return "refused-shape"
    for name,data in (("first",first),("second",second)):
        native.require(case[name+"_offset"]+case[name+"_length"]<=len(data),
                       "Shape-admitted view must be fully resident")
    a=first[case["first_offset"]:case["first_offset"]+case["first_length"]]
    if b"\0" not in a:return "refused-first-NUL"
    if case["export"]==PARSE:
        b=second[case["second_offset"]:case["second_offset"]+case["second_length"]]
        if b"\0" not in b:return "refused-second-NUL"
        return "admitted-parse"
    return "admitted-next"

def exact_hex(value,message):
    native.require(type(value) is str,message)
    try:raw=bytes.fromhex(value)
    except ValueError as error:raise ValueError(message) from error
    same(raw.hex(),value,message)
    return raw

def public_case(case,control=False):
    fields=set(CASE_FIELDS)
    extras={"variant","wrong_return_code","wrong_first_after_hex","wrong_second_after_hex"} if control else set()
    native.require(type(case) is dict and set(case)==fields|extras,"Unexpected helper case fields")
    native.require(type(case["id"]) is str and type(case["family"]) is str,"Case labels must be text")
    native.require(case["export"] in EXPORTS,"Wrong helper export")
    first,second=case_inputs(case)
    if control:
        native.require(case["variant"] in VARIANTS,"Wrong incorrect implementation label")
        exact_u64(case["wrong_return_code"],"Exact incorrect witness return required")
        for name,data in (("first",first),("second",second)):
            same(len(exact_hex(case["wrong_"+name+"_after_hex"],"Incorrect witness exact bytes")),
                 len(data),"Wrong witness enclosing root length")
    return {**{name:case[name] for name in fields},"oracle_entry":ORACLE_MAP[case["export"]],
            "classification":classification(case)}

def model(case):
    public_case(case,"variant" in case)
    result=catalog.expected(case)
    native.require(type(result) is dict and set(result)=={
        "return_code","first_after_hex","second_after_hex","original_entries","ordered_stores",
        "parameter_offset","value_offset"},"Unexpected independent model result")
    exact_u64(result["return_code"],"Exact model return required")
    first,second=case_inputs(case)
    after0=exact_hex(result["first_after_hex"],"Exact complete first postimage required")
    after1=exact_hex(result["second_after_hex"],"Exact complete second postimage required")
    same((len(after0),len(after1)),(len(first),len(second)),"Model enclosing-root extent differs")
    native.require(type(result["original_entries"]) is int and result["original_entries"] in (0,1),
                   "Exact original entry prediction required")
    category=classification(case);admitted=category.startswith("admitted-")
    same(result["original_entries"],int(admitted),"Entry prediction differs from independent full-root admission")
    if not admitted:
        same(result["return_code"],author.HIA_BAD_SHAPE,"Refused views must return adapter shape code")
        same((after0.hex(),after1.hex()),(first.hex(),second.hex()),"Refusal changed an enclosing root")
        same(result["ordered_stores"],[],"Refusal model reported a write")
        same((result["parameter_offset"],result["value_offset"]),(None,None),"Refusal model reported offsets")
    elif case["export"]==PARSE:
        native.require(result["return_code"] in (0,1),"Readonly parser returns a boolean")
        same((after0.hex(),after1.hex()),(first.hex(),second.hex()),"Readonly parser model mutated a root")
        same(result["ordered_stores"],[],"Readonly parser model reported a write")
        same((result["parameter_offset"],result["value_offset"]),(None,None),"Readonly model reported offsets")
    else:
        at0,at1=case["first_offset"],case["second_offset"]
        nul=first[at0:at0+case["first_length"]].index(0)
        native.require(result["return_code"]<=nul,"Next cursor passes original first NUL")
        p=exact_u64(result["parameter_offset"],"Exact parameter offset required")
        v=exact_u64(result["value_offset"],"Exact value offset/sentinel required")
        native.require(p<=nul and (v==MASK64 or v<=nul),"Returned offsets escape admitted argument view")
        same(after0[:at0].hex(),first[:at0].hex(),"Argument prefix outside view changed")
        same(after0[at0+nul:].hex(),first[at0+nul:].hex(),"Original first-NUL suffix changed")
        same(after1[:at1].hex(),second[:at1].hex(),"Metadata prefix outside view changed")
        same(after1[at1+16:].hex(),second[at1+16:].hex(),"Complete metadata tail changed")
        same(after1[at1:at1+16].hex(),(p.to_bytes(8,"little")+v.to_bytes(8,"little")).hex(),
             "Metadata offsets are not exact LE64 fields")
        stores=result["ordered_stores"];native.require(type(stores) is list,"Independent model store list required")
        roots={"first":bytearray(first),"second":bytearray(second)};metadata=[];argument_count=0
        for entry in stores:
            native.require(type(entry) is dict and set(entry)=={"root","offset","allocation_offset","before","after"},
                           "Unexpected independent model store fields")
            name=entry["root"];native.require(name in roots,"Unknown independent model root")
            off=entry["offset"];position=entry["allocation_offset"]
            native.require(type(off) is int and type(position) is int and
                           position==case[name+"_offset"]+off and 0<=position<len(roots[name]),
                           "Independent model store outside enclosing root")
            for key in ("before","after"):
                native.require(type(entry[key]) is int and 0<=entry[key]<=255,"Invalid model byte store")
            same(roots[name][position],entry["before"],"Independent store does not observe its predecessor")
            if name=="first":
                native.require(not metadata and 0<=off<=nul and entry["after"]==0,
                               "Argument zero-store order differs from the independent contract")
                argument_count+=1
            else:metadata.append(off)
            roots[name][position]=entry["after"]
        native.require(argument_count<=3,"Too many independent argument zero stores")
        same(metadata,list(range(16)),"Independent metadata publication order differs")
        same((bytes(roots["first"]).hex(),bytes(roots["second"]).hex()),(after0.hex(),after1.hex()),
             "Independent ordered model stores do not yield its final roots")
    return result

def linux_observation(observation,word):
    exact_u64(word,"Exact original observation word required")
    return dict(**observation,observations=word,original_entries=word&MASK32,
                observation_upper_word=word>>32)

def guard_pattern(role,side,length):
    native.require(role in ("hia-first","hia-second","linux-first","linux-second") and
                   side in ("left","right") and GUARD_BYTES<=length<=GUARD_BYTES+7,
                   "Invalid guard description")
    seed=hashlib.sha256(("cmdline_helpers-v1/"+role+"/"+side).encode("ascii")).digest()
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
    first,second=case_inputs(case);a,b=alignment_pair(index)
    return dict(first=OwnedBuffer(first,side+"-first",(a-case["first_offset"])%8),
                second=OwnedBuffer(second,side+"-second",(b-case["second_offset"])%8))

def pair_snapshot(pair):
    native.require(set(pair)=={"first","second"},"Wrong physical root set")
    return {name:value.snapshot() for name,value in pair.items()}

def root_hex(snapshot):
    raw=exact_hex(snapshot["bytes_hex"],"Complete observed allocation hex required")
    begin=snapshot["root_offset"];size=snapshot["root_bytes"]
    native.require(type(begin) is int and type(size) is int and 0<=begin<=len(raw) and
                   0<=size<=len(raw)-begin,"Observed root outside allocation")
    return raw[begin:begin+size].hex()

def physical_arguments(case,before):
    args=[before["first"]["root_address"]+case["first_offset"],case["first_length"],
          before["second"]["root_address"]+case["second_offset"],case["second_length"]]
    for value in args:exact_u64(value,"Exact full physical argument required")
    return args

def verify_memory(observation,case,index,side,first_after_hex,second_after_hex):
    native.require(type(observation) is dict and set(observation)=={"before","after"},"Unexpected memory observation")
    first,second=case_inputs(case)
    final0=exact_hex(first_after_hex,"Complete expected first root required")
    final1=exact_hex(second_after_hex,"Complete expected second root required")
    a,b=alignment_pair(index);before=observation["before"]
    native.require(type(before) is dict and set(before)=={"first","second"},"Missing or fabricated physical roots")
    alignments=((a-case["first_offset"])%8,(b-case["second_offset"])%8)
    wanted_before={};wanted_after={}
    for name,initial,final,alignment in zip(("first","second"),(first,second),(final0,final1),alignments,strict=True):
        address=before[name]["address"]
        wanted_before[name]=snapshot_value(address,initial,side+"-"+name,alignment,initial)
        wanted_after[name]=snapshot_value(address,initial,side+"-"+name,alignment,final)
    same(observation,dict(before=wanted_before,after=wanted_after),
         "Complete allocations, enclosing roots, alignment, guards or bytes differ")
    arguments=physical_arguments(case,wanted_before)
    same((arguments[0]%8,arguments[2]%8),(a,b),"Actual ABI pointer alignment differs")
    return arguments

def verify_disjoint(hia,linux):
    spans=[]
    same(sorted(hia["buffers"]["before"]),["first","second"],"Wrong HIA physical roots")
    same(sorted(linux["buffers"]["before"]),["first","second"],"Wrong original C physical roots")
    for observation in (hia,linux):
        for item in observation["buffers"]["before"].values():
            start=item["address"];end=start+item["allocation_bytes"];spans.append((start,end))
    same(len(spans),4,"Independent allocation count differs")
    spans.sort()
    native.require(all(left[1]<=right[0] for left,right in zip(spans,spans[1:])),
                   "First/second or HIA/reference allocations overlap")

def verify_target(observation,case,index,side,result,first_after_hex,second_after_hex):
    native.require(type(observation) is dict and set(observation)=={
        "result","first_after_hex","second_after_hex","buffers"},"Unexpected target observation")
    exact_u64(observation["result"],"Exact target return required")
    same(observation["result"],result,"Target return differs")
    same(observation["first_after_hex"],first_after_hex,"Target complete first root differs")
    same(observation["second_after_hex"],second_after_hex,"Target complete second root differs")
    return verify_memory(observation["buffers"],case,index,side,first_after_hex,second_after_hex)

def verify_observation(row,index,case,buffer_index=None):
    if buffer_index is None:buffer_index=index
    expected=model(case);public=public_case(case)
    native.require(type(row) is dict and set(row)==set(public)|{"index","model","hia","linux"},
                   "Unexpected observation fields")
    same({k:row[k] for k in set(public)|{"index","model"}},
         dict(index=index,**public,model=expected),"Raw case, model or ordering differs")
    wanted=(expected["return_code"],expected["first_after_hex"],expected["second_after_hex"])
    verify_target(row["hia"],case,buffer_index,"hia",*wanted)
    linux=row["linux"]
    native.require(type(linux) is dict and set(linux)=={
        "result","first_after_hex","second_after_hex","buffers","observations",
        "original_entries","observation_upper_word"},"Unexpected original C observation")
    base={k:linux[k] for k in ("result","first_after_hex","second_after_hex","buffers")}
    verify_target(base,case,buffer_index,"linux",*wanted)
    same(linux,linux_observation(base,expected["original_entries"]),
         "Original entry or fixed-zero upper word differs from independent admission")
    verify_disjoint(row["hia"],linux)
    return expected

def verify_compiled_region(actual,originals):
    same(sorted(actual),sorted(("function","source_upstream_path","source_local_path","source_bytes",
         "source_sha256","source_git_blob","byte_offset","bytes","sha256","compiled_file")),
         "Wrong compiled region field set")
    row=actual["compiled_file"]
    same(row["local_path"],str((SHIM/"original_regions"/(actual["function"]+".inc")).relative_to(ROOT)),
         "Compiled region path changed")
    source=originals[actual["source_upstream_path"]]
    same(actual["source_local_path"],str((REF/actual["source_upstream_path"]).relative_to(ROOT)),
         "Compiled region parent path changed")
    same(len(source),actual["source_bytes"],"Compiled region parent size differs")
    same(native.sha(source),actual["source_sha256"],"Compiled region parent SHA differs")
    same(hashlib.sha1(b"blob "+str(len(source)).encode()+b"\0"+source).hexdigest(),actual["source_git_blob"],
         "Compiled region parent Git identity differs")
    offset=actual["byte_offset"];size=actual["bytes"]
    native.require(type(offset) is int and type(size) is int and 0<=offset<=len(source) and
                   0<size<=len(source)-offset,"Compiled region is outside complete original")
    region=source[offset:offset+size]
    same((ROOT/row["local_path"]).read_bytes().hex(),region.hex(),"Compiled region bytes differ from original")
    same(len(region),row["bytes"],"Compiled region size differs")
    same(native.sha(region),actual["sha256"],"Compiled region source SHA differs")
    same(native.sha(region),row["sha256"],"Compiled region file SHA differs")
    same(hashlib.sha1(b"blob "+str(size).encode()+b"\0"+region).hexdigest(),row["git_blob"],
         "Compiled region Git identity differs")
    return region

def reference_files():
    lock=strict(LOCK.read_bytes());host=strict(HOST_LOCK.read_bytes())
    same(lock,author.source_lock(),"Original source lock differs from deterministic author")
    same(native.sha(HOST_LOCK.read_bytes()),HOST_LOCK_SHA256,"Frozen host reference lock differs")
    for value in (lock,host):
        same(value["commit"],LINUX_COMMIT,"Wrong Linux commit")
        same(value["repository"],"gregkh/linux","Wrong Linux repository")
    names=sorted(["Makefile","lib/cmdline.c","lib/vsprintf.c","lib/kstrtox.c","lib/kstrtox.h",
                  "lib/ctype.c","lib/string.c","lib/string_helpers.c","lib/tests/cmdline_kunit.c",
                  "include/linux/args.h","include/linux/ctype.h","include/linux/kernel.h",
                  "include/linux/kstrtox.h","include/linux/limits.h","include/linux/math.h",
                  "include/linux/overflow.h","include/linux/sizes.h","include/linux/string.h","include/linux/types.h"])
    same(sorted(str(p.relative_to(REF)) for p in REF.rglob("*") if p.is_file()),names,
         "Complete original directory differs")
    def check(row):
        name=row["local_path"]
        native.require(not Path(name).is_absolute() and all(p not in ("",".","..") for p in name.split("/")),
                       "Noncanonical source-relative path")
        path=ROOT/name;raw=path.read_bytes()
        same(len(raw),row["bytes"],"Retained source size changed")
        same(native.sha(raw),row["sha256"],"Retained source SHA changed")
        same(hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest(),row["git_blob"],
             "Retained source Git identity changed")
        return raw
    combined=lock["files"]+host["supplemental_originals"]
    same(len(combined),19,"Complete source and supplemental originals must be disjoint")
    same(sorted(row["upstream_path"] for row in combined),names,"Wrong original source set")
    same(sorted(combined,key=lambda row:row["upstream_path"]),host["complete_original_file_inventory"],
         "Complete host original inventory differs from pinned source and supplement")
    originals={}
    for row in combined:
        name=row["upstream_path"]
        same(row["local_path"],str((REF/name).relative_to(ROOT)),"Original Linux location changed")
        native.require(name not in originals,"Duplicate original source")
        originals[name]=check(row)
    check(host["source_lock"]);same(host["source_lock"]["local_path"],str(LOCK.relative_to(ROOT)),"Wrong source lock")
    same(host["original_source_modifications"],False,"Original Linux text must remain unchanged")
    sources=["lib/cmdline.c","lib/ctype.c","lib/kstrtox.c"]
    headers=["include/linux/args.h","include/linux/ctype.h","include/linux/kstrtox.h",
             "include/linux/overflow.h","lib/kstrtox.h"]
    same(host["compiled_originals"],sources,"Wrong whole original C includes")
    same(host["compiled_original_headers"],headers,"Wrong original headers")
    for key in ("whole_vsprintf_translation_unit_compiled","whole_string_translation_unit_compiled",
                "whole_string_helpers_translation_unit_compiled","original_kernel_tests_executed"):
        same(host[key],False,"Exact regions and extracted test data must not be described as executed whole units")
    same(host["host_wrapper"]["local_path"],str(WRAPPER.relative_to(ROOT)),"Wrong original C wrapper")
    same(host["host_wrapper"]["exports"],list(ORACLE_NAMES),"Wrong C exports")
    same(host["shim_include_directory"],str(SHIM.relative_to(ROOT)),"Wrong shim directory")
    adapter=host["adapter_abi"]
    same(adapter["all_lengths_bits"],64,"Full-width C view lengths required")
    same(adapter["shape_refusal"],author.HIA_BAD_SHAPE,"C adapter refusal code differs")
    same(adapter["shape_refusal_before_loads"],True,"Shape must precede loads")
    same(adapter["refusal_before_stores"],True,"Admission must precede stores")
    for export in EXPORTS:
        desc=adapter[ORACLE_MAP[export]]
        same(desc["machine_words"],4,"Wrong C physical signature")
        same(desc["view_codes"],[6,6] if export==PARSE else [7,7],"Wrong C view effects")
    same(host["original_call_observation"],{
        "WARN_counter_present":False,"admission_not_return_code_controls_count":True,
        "getter":GETTER_EXPORT,"high32":"fixed zero",
        "increment":"immediately before one unchanged target call",
        "low32":"actual adapter-observed original invocations,0 or1","reset":"every wrapper entry"},
         "Original serial entry observation contract differs")
    for key,value in (("plain_char_unsigned",True),("compiler_family","GCC"),("int_bits",32),
                      ("long_bits",64),("pointer_bits",64),("size_t_bits",64)):
        same(host["host_environment"][key],value,"Required C environment differs")
    same(host["reference_output_observation"]["full_final_roots_required"],True,"Complete original final roots required")
    same(host["reference_output_observation"]["per_original_C_load_store_trace_claimed"],False,
         "Whole-root observations are not individual machine stores")
    same(host["generic_string_selection"],dict(
        __HAVE_ARCH_STRLEN_must_be_undefined=True,__HAVE_ARCH_STRNCMP_must_be_undefined=True,
        builtin_substitution_forbidden=True,exact_generic_regions=True,functions=["strlen","strncmp"]),
         "Original generic string implementations must not be substituted")
    functions=("simple_strntoull","simple_strtoull","simple_strtoul","simple_strtol","strncmp","strlen","skip_spaces")
    regions=(("lib/vsprintf.c",2057,610),("lib/vsprintf.c",2939,147),
             ("lib/vsprintf.c",3383,122),("lib/vsprintf.c",3796,175),
             ("lib/string.c",6275,221),("lib/string.c",8748,117),("lib/string_helpers.c",19743,92))
    expected_shims=sorted(["linux/"+name+".h" for name in
                    ("args","compiler","const","ctype","errno","export","kernel","kstrtox",
                     "limits","math64","overflow","string","types","uaccess")]+
                    ["original_regions/"+name+".inc" for name in functions])
    actual_shims={str(path.relative_to(SHIM)):path for path in SHIM.rglob("*") if path.is_file()}
    same(sorted(actual_shims),expected_shims,"Wrong complete shim/region set")
    same(sorted(host["host_shims"]),expected_shims,"Wrong frozen shim inventory")
    for row in [host["host_wrapper"],host["documentation"],host["case_source"],
                host["original_test_data"],host["fixed_Makefile"],
                *host["compiler_semantics_sources"],*host["host_shims"].values()]:
        check(row)
    same(host["case_source"]["local_path"],str(Path(catalog.__file__).resolve().relative_to(ROOT)),"Wrong catalog")
    same(host["original_test_data"]["local_path"],str(VECTORS.relative_to(ROOT)),"Wrong original test data")
    same(host["documentation"]["local_path"],str(HOST_DOC.relative_to(ROOT)),"Wrong C reference documentation")
    same(len(host["compiled_regions"]),7,"Exactly seven original function regions must be compiled")
    same([row["function"] for row in host["compiled_regions"]],list(functions),"Wrong original region order")
    for row,(source,offset,size) in zip(host["compiled_regions"],regions,strict=True):
        same((row["source_upstream_path"],row["byte_offset"],row["bytes"]),(source,offset,size),
             "Compiled original region range differs")
        verify_compiled_region(row,originals)
    prototype=host["noncompiled_prototype_evidence"]["int_pow"]
    raw=prototype["complete_original_text"].encode("utf-8")
    same(prototype["complete_original_local_path"],str((REF/"include/linux/math.h").relative_to(ROOT)),
         "Wrong noncompiled prototype parent path")
    same(raw.hex(),originals["include/linux/math.h"].hex(),"Noncompiled prototype parent differs from complete retained original")
    same(len(raw),prototype["bytes"],"Noncompiled prototype parent size differs")
    same(native.sha(raw),prototype["sha256"],"Noncompiled prototype parent SHA differs")
    same(hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest(),prototype["git_blob"],
         "Noncompiled prototype parent Git differs")
    start=prototype["prototype_byte_offset"];amount=prototype["prototype_bytes"];text=raw[start:start+amount]
    same(text.decode("utf-8"),prototype["prototype_text"],"Noncompiled declaration differs")
    same(native.sha(text),prototype["prototype_sha256"],"Noncompiled declaration SHA differs")
    same(prototype["used_only_for_discarded_non_target_definitions"],True,"Non-target declaration scope differs")
    files={"cmdline_helpers_v1_locked/"+name:originals[name] for name in sources+headers}
    files["oracle.c"]=WRAPPER.read_bytes()
    for name,path in actual_shims.items():files["include/"+name]=path.read_bytes()
    same(len(files),30,"Exactly thirty explicit original/wrapper/shim/region inputs required")
    same(host["required_actual_C_dependency_files"],sorted(files),"Frozen actual dependency membership differs")
    same(sorted(host["compile_input_layout"]),sorted(files),"Frozen compile layout differs")
    for name,row in host["compile_input_layout"].items():
        same(check(row).hex(),files[name].hex(),"Exact C compile input differs")
    same(host["compile_environment"],REFERENCE_ENV,"Frozen C environment differs")
    same(host["required_compile_flags"],REFERENCE_FLAGS,"Frozen C flags differ")
    same(host["compile_recipe_suffix"],REFERENCE_SUFFIX,"Frozen C compile suffix differs")
    same(host["link_validation_requirements"]["dynamic_exports"],list(ORACLE_NAMES),"Wrong linked C exports")
    same(host["link_validation_requirements"]["unresolved_symbols"],0,"Undefined original C imports forbidden")
    same(host["link_validation_requirements"]["no_relaxation_if_garbage_collection_or_no_undefined_gate_fails"],
         True,"Original C linker validation may not be relaxed")
    return files

def reference_argv(compiler,output):
    suffix=[value.replace("{output}",str(output)) for value in REFERENCE_SUFFIX]
    return [str(compiler),*REFERENCE_FLAGS,*suffix]

def bind_reference(library):
    for export in EXPORTS:
        function=getattr(library,ORACLE_MAP[export])
        function.argtypes=[C.c_void_p,C.c_uint64,C.c_void_p,C.c_uint64]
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
    same(resolved,expected,"Actual C dependency set differs from the 30 retained inputs")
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
    receipt=dict(schema="heptakernel.linux-cmdline-helpers-host-oracle.v1",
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
    path=output/"linux-cmdline-helpers.so";parsed=inspect_reference(path)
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
    return dict(result=result,first_after_hex=root_hex(after["first"]),
                second_after_hex=root_hex(after["second"]),buffers=dict(before=before,after=after))

def invoke_getter(events,counts,phase,index,function):
    common=dict(phase=phase,index=index,entry=GETTER_EXPORT,arguments=[],buffers=None)
    events.write(encoded(dict(common,event="attempt"))+"\n");events.flush()
    result=int(function())
    exact_u64(result,"Actual getter return outside u64");counts[phase]+=1
    events.write(encoded(dict(common,event="return",result=result))+"\n");events.flush()
    return result

def call_triplet(loaded,oracle,c_address,c_text,events,counts,phase,index,case,buffer_index,pairs=None):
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
    wrong=(case["wrong_return_code"],case["wrong_first_after_hex"],case["wrong_second_after_hex"])
    wanted=(correct["return_code"],correct["first_after_hex"],correct["second_after_hex"])
    native.require(wrong!=wanted and correct["original_entries"]==1,
                   "Incorrect template lacks an admitted distinguishing witness")
    native.require(type(row) is dict and set(row)==set(public)|{
        "index","variant","model","hia","linux","discrepancy_detected"},"Unexpected control observation")
    same({k:row[k] for k in set(public)|{"index","variant","model","discrepancy_detected"}},
         dict(index=index,variant=case["variant"],**public,model=correct,discrepancy_detected=True),
         "Incorrect witness metadata, independent model or discrepancy flag differs")
    verify_target(row["hia"],case,ORDINARY_COUNT+index,"hia",*wrong)
    linux=row["linux"]
    native.require(type(linux) is dict and set(linux)=={
        "result","first_after_hex","second_after_hex","buffers","observations",
        "original_entries","observation_upper_word"},"Unexpected control original observation")
    base={k:linux[k] for k in ("result","first_after_hex","second_after_hex","buffers")}
    verify_target(base,case,ORDINARY_COUNT+index,"linux",*wanted)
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
        hia,linux=call_triplet(loaded,reference,c_address,c_text,events,counts,"incorrect",index,case,ORDINARY_COUNT+index)
        row=dict(index=index,variant=variant,**public_case(case,True),model=model(case),hia=hia,linux=linux,
                 discrepancy_detected=(hia["result"],hia["first_after_hex"],hia["second_after_hex"])!=
                                     (linux["result"],linux["first_after_hex"],linux["second_after_hex"]))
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
    families=Counter();by_export=Counter();categories=Counter();alignments=Counter();returns=Counter()
    admitted=refused=entries=upper=first_changed=second_changed=allocations=0;tuples=set()
    for row in rows:
        families[row["family"]]+=1;by_export[row["export"]]+=1;categories[row["classification"]]+=1
        accepted=row["model"]["original_entries"];admitted+=accepted;refused+=1-accepted
        entries+=row["linux"]["original_entries"];upper+=row["linux"]["observation_upper_word"]
        returns[row["export"]+"/"+str(row["hia"]["result"])]+=1
        first_changed+=int(row["hia"]["first_after_hex"]!=row["first_hex"])
        second_changed+=int(row["hia"]["second_after_hex"]!=row["second_hex"])
        roots=row["hia"]["buffers"]["before"];allocations+=2*len(roots)
        actual=physical_arguments(row,roots)
        pair=str(actual[0]%8)+"/"+str(actual[2]%8)
        alignments[row["export"]+"/"+pair]+=1
        tuples.add(tuple(row[name] for name in CASE_FIELDS if name not in ("id","family")))
    return dict(calls=len(rows),admitted_calls=admitted,refused_shape_or_NUL=refused,
                returns=dict(returns),families=dict(families),by_export=dict(by_export),
                classifications=dict(categories),original_entries=entries,fixed_zero_upper_word_sum=upper,
                changed_first_roots=first_changed,changed_second_roots=second_changed,
                observed_ABI_alignments=dict(alignments),independent_guarded_allocations=allocations,
                unique_complete_argument_tuples=len(tuples),
                repeated_complete_argument_tuple_calls=len(rows)-len(tuples),
                complete_catalog_order_and_multiplicity_preserved=True)

def verify_ordinary_records(stream,events):
    rows=[];seen_ids=set();scheduled=list(catalog.cases())
    for index,case in enumerate(scheduled):
        line=stream.readline();native.require(bool(line),"Missing ordinary observation")
        row=strict(line);verify_observation(row,index,case)
        native.require(case["id"] not in seen_ids,"Duplicate case ID");seen_ids.add(case["id"])
        verify_triplet_events(events,"ordinary",index,case,row);rows.append(row)
    same(stream.read(),"","Trailing ordinary observations")
    summary=ordinary_summary(rows)
    same(summary["calls"],ORDINARY_COUNT,"Incomplete fixed ordinary schedule")
    same(summary["by_export"],dict(Counter(case["export"] for case in scheduled)),"Wrong ordinary export schedule")
    same(summary["classifications"],dict(Counter(classification(case) for case in scheduled)),
         "Incomplete independently derived admission schedule")
    same(summary["original_entries"],summary["admitted_calls"],"Original entries differ from full admission")
    same(summary["fixed_zero_upper_word_sum"],0,"Unexpected high-word observation")
    for export in EXPORTS:
        observed={int(key[len(export)+1:].split("/")[0]) for key in summary["observed_ABI_alignments"]
                  if key.startswith(export+"/")}
        same(sorted(observed),list(range(8)),"Incomplete actual first ABI alignments")
        observed={int(key.rsplit("/",1)[1]) for key in summary["observed_ABI_alignments"]
                  if key.startswith(export+"/")}
        same(sorted(observed),list(range(8)),"Incomplete actual second ABI alignments")
    return summary

def counts_summary(ordinary,control_rows,owned,protected):
    same(len(control_rows),3,"Incomplete incorrect implementation observations")
    same(owned["original_sequence_calls"],7,"Incomplete original sequential schedule")
    same(owned["extra_reuse_calls"],6,"Incomplete extra reuse schedule")
    same(owned["reuse_calls"],13,"Incomplete complete reuse schedule")
    same(owned["between_call_update_events"],4,"Incomplete explicit caller update schedule")
    correct=ordinary["calls"]+owned["calls"]+protected["calls"];total=correct+len(control_rows)
    entries=(ordinary["original_entries"]+owned["original_entries"]+protected["original_entries"]+
             sum(row["linux"]["original_entries"] for row in control_rows))
    upper=(ordinary["fixed_zero_upper_word_sum"]+owned["fixed_zero_upper_word_sum"]+
           protected["fixed_zero_upper_word_sum"]+
           sum(row["linux"]["observation_upper_word"] for row in control_rows))
    same(upper,0,"Original getter upper words must be fixed zero")
    phases={phase+"-"+kind:count for phase,count in (
        ("ordinary",ordinary["calls"]),("geometry",owned["geometry_calls"]),("reuse",owned["reuse_calls"]),
        ("incorrect",len(control_rows)),("protected",protected["calls"]))
        for kind in ("HIA","wrapper","getter")}
    allocations=(ordinary["independent_guarded_allocations"]+owned["actual_allocations"]+
                 protected["actual_allocations"]+sum(2*len(row["hia"]["buffers"]["before"]) for row in control_rows))
    return dict(ordinary_calls=ordinary["calls"],geometry_calls=owned["geometry_calls"],
                original_sequence_calls=owned["original_sequence_calls"],extra_reuse_calls=owned["extra_reuse_calls"],
                reuse_calls=owned["reuse_calls"],subject_calls=correct,total_hia_calls=total,
                protected_calls=protected["calls"],incorrect_variant_calls=len(control_rows),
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
    build=verify_build_reference(report["build_report"],abi["exports"],identity(author.SOURCE))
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
                saved_original_sequence_calls=owned["original_sequence_calls"],saved_extra_reuse_calls=owned["extra_reuse_calls"],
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
                saved_by_export=ordinary["by_export"],saved_classifications=ordinary["classifications"],
                static_builds_recomputed=4,static_export_paths_recomputed=8,original_C_dependency_files=30,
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
