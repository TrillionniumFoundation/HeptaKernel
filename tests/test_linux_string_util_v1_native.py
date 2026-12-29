#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify four bounded HIA string utilities with exact original-C references and complete owned roots."""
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
import author_linux_string_util_v1 as author
import linux_string_util_v1_cases as catalog
import check_linux_string_util_v1_host_reference as reference_check
import hia_primitives_native as native
import linux_string_util_v1_memory as memory
SCHEMA="heptakernel.linux-string-util-native.v1"
LOCK=ROOT/"compatibility/native-linux-string-util-v1-linux-source-lock.json"
HOST_LOCK=ROOT/"compatibility/native-linux-string-util-v1-host-reference-lock.json"
REF=ROOT/"tests/linux_reference/string_util_v1_locked"
SHIM=ROOT/"tests/linux_reference/string_util_v1_shim"
WRAPPER=ROOT/"tests/linux_reference/string_util_v1.c"
VECTORS=ROOT/"tests/fixtures/linux_string_util_v1/ctype-parent.json"
HOST_DOC=ROOT/"docs/native-linux-string-util-v1-host-reference.md"
LINUX_COMMIT="7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
HOST_LOCK_SHA256="79b83f329578ff3d19169e7648d0f3ec16570cdcc53ed78a7bbea2c60dec454c"
REFERENCE_CHECK_SHA256="8c47a6a0da5f8643e5ce87685218eb510ad28019141985a8960e4e0c8d3d59a4"
SKIP="native_linux_skip_spaces_v1"
TRIM="native_linux_strim_v1"
STREQ="native_linux_sysfs_streq_v1"
REPLACE="native_linux_strreplace_v1"
EXPORTS=(SKIP,TRIM,STREQ,REPLACE)
ORACLE_MAP={SKIP:"reference_linux_skip_spaces_v1",TRIM:"reference_linux_strim_v1",
            STREQ:"reference_linux_sysfs_streq_v1",REPLACE:"reference_linux_strreplace_v1"}
GETTER_EXPORT="reference_linux_string_util_observations_v1"
ORACLE_NAMES=tuple(ORACLE_MAP.values())+(GETTER_EXPORT,)
VARIANTS=("trim-store-at-old-nul","replace-uses-new-selector","sysfs-accepts-non-newline")
ORDINARY_COUNT=3822
CASE_FIELDS=("id","family","export","first_hex","second_hex","first_length","second_length",
             "first_offset","second_offset","raw_old","raw_new")
INT64_MAX=(1<<63)-1
REFERENCE_ENV={"PATH":"/usr/bin:/bin","LC_ALL":"C"}
DEPENDENCY_TARGET="heptakernel-string-util-reference"
REFERENCE_FLAGS=["-std=gnu11","-O2","-fno-strict-overflow","-fwrapv","-funsigned-char","-fno-builtin","-fno-strict-aliasing","-fno-tree-loop-distribute-patterns","-fno-stack-protector","-fvisibility=hidden","-ffunction-sections","-fdata-sections","-Werror=implicit-function-declaration","-nostdinc","-nostdlib","-shared","-fPIC","-Wl,--gc-sections","-Wl,--no-undefined","-Wl,-Bsymbolic","-Wl,--build-id=none","-Wl,-z,noexecstack"]
REFERENCE_SUFFIX=["-MD","-MF","{output}/oracle.d","-MT","heptakernel-string-util-reference","-I{output}/include","-o","{output}/linux-string-util.so","{output}/oracle.c"]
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
SCOPE=dict(logical_parameters={SKIP:[6],TRIM:[7],STREQ:[6,6],REPLACE:[7,1,1]},
 physical_argument_words={SKIP:2,TRIM:2,STREQ:4,REPLACE:4},
 ordinary_allocations_per_triplet={SKIP:2,TRIM:2,STREQ:4,REPLACE:2},
 guard_minimum_bytes_per_side=GUARD_BYTES,allocation_extra_alignment_bytes=7,
 requested_actual_ABI_alignments=list(range(8)),complete_enclosing_roots_observed=True,
 complete_raw_u64_view_lengths_retained=True,complete_raw_u64_selector_arguments_retained=True,
 view_offsets_distinct_from_root_geometry=True,one_view_entries_have_no_second_allocation=True,
 guarded_live_disjoint_roots=True,intermediate_machine_memory_writes_observed=False,
 independent_model_ordered_stores_are_not_native_store_trace=True,
 same_byte_store_counts_not_inferred_from_native_final_bytes=True,
 skip_and_sysfs_roots_readonly=True,trim_and_replace_first_root_exclusive_mutable=True,
 accepted_owned_view_lengths_fully_resident=True,view_length_minimum=1,view_length_maximum=4096,
 strict_two_NUL_admission_for_sysfs=True,sysfs_all_shapes_checked_before_first_data_access=True,
 both_shapes_then_first_NUL_before_second_NUL=True,original_first_NUL_suffix_preserved=True,
 enclosing_prefixes_and_complete_suffixes_preserved=True,
 original_strim_mutates_actual_caller_root=False,
 original_strim_actual_C_array_bytes=4097,original_strim_same_array_prefix_bytes=1,
 original_strim_input_copied_through_first_NUL=True,
 strim_adapter_publishes_one_original_terminator_only_for_nonempty_input=True,
 strim_adapter_copies_complete_private_array_back=False,
 strim_empty_call_has_no_caller_store=True,
 original_strreplace_mutates_actual_caller_root=True,
 original_pointer_offsets_computed_after_call=True,
 original_strim_pointer_domain_not_inferred_from_numeric_wrap_flags=True,
 selector_projection_low8=True,raw_selector_bits_not_lost_in_journal=True,
 replacement_uses_original_first_NUL_extent=True,
 catalog_same_allocation_sequences=6,catalog_same_allocation_calls=21,caller_input_update_events=6,
 protected_boundary_campaign="ordinary host mappings in isolated fork children",
 protected_inaccessible_cases="Explicit raw-ABI access-order probes; inaccessible bytes are not claimed observed.",
 protected_strim_reference_scope="Original C operates in its prefixed private array; the wrapper observes caller admission and publishes the original terminator.",
 wrapper_entry_counter_observed=True,upper_word_is_fixed_zero=True,warning_request_counter_present=False,
 serial_wrapper_getter_pairing=True,counter_thread_safety_claimed=False,
 original_entry_admission="Full shapes, then bounded first NUL; sysfs additionally scans the second view after the first succeeds.",
 actual_C_dependency_files=13,compiled_whole_original_units=("lib/ctype.c",),
 compiled_original_regions=("strlen","skip_spaces","strim","sysfs_streq","strreplace"),
 complete_region_parent_originals_retained=True,
 whole_string_translation_unit_compiled=False,whole_string_helpers_translation_unit_compiled=False,
 generic_strlen_selected=True,original_C_userspace_only=True,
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
    return catalog.preflight()


def exact_u64(value,message):
    native.require(type(value) is int and 0<=value<=MASK64,message)
    return value

def inputs():
    paths={Path(__file__).resolve(),Path(author.__file__).resolve(),Path(catalog.__file__).resolve(),
           Path(reference_check.__file__).resolve(),author.SOURCE,author.ABI,LOCK,HOST_LOCK,
           WRAPPER,VECTORS,HOST_DOC,ROOT/"tests/linux_string_util_v1_source_eval.py",
           ROOT/"tests/replay_linux_string_util_v1.py",ROOT/"tools/linux_string_util_v1.mk",
           ROOT/"tests/linux_string_util_v1_memory.py",
           ROOT/"compatibility/disk-init-boot-stack-abi.json",
           ROOT/"compatibility/hia-view-prelink24-lock.json",
           ROOT/"src/hia_view_prelink.hepta",ROOT/"src/hia_view_prelink24.hepta"}
    paths.update(ROOT/name for name in QUALIFICATION_INPUTS+HELPER_MODULES)
    paths.update(Path(row["path"]) for row in author.fixed_inputs())
    paths.update(ROOT/row["local_path"] for row in author.PARENTS)
    same(native.sha(HOST_LOCK.read_bytes()),HOST_LOCK_SHA256,"Frozen host reference lock differs")
    same(native.sha(Path(reference_check.__file__).read_bytes()),REFERENCE_CHECK_SHA256,
         "Frozen original-reference checker differs")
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
    return {SKIP:dict(parameters=[6],effects=10),TRIM:dict(parameters=[7],effects=14),
            STREQ:dict(parameters=[6,6],effects=10),REPLACE:dict(parameters=[7,1,1],effects=14)}


def case_inputs(case):
    native.require(case["export"] in EXPORTS,"Unknown string-utility export")
    first=exact_hex(case["first_hex"],"Complete first enclosing root required")
    second=exact_hex(case["second_hex"],"Complete second enclosing root required")
    for name,data in (("first",first),("second",second)):
        exact_u64(case[name+"_length"],"Complete raw "+name+" length must be u64")
        offset=case[name+"_offset"]
        native.require(type(offset) is int and 0<=offset<=len(data),
                       "ABI view base lies outside complete enclosing root")
    for name in ("raw_old","raw_new"):exact_u64(case[name],"Complete raw selector must be u64")
    if case["export"]!=STREQ:
        same((second.hex(),case["second_length"],case["second_offset"]),("",0,0),
             "One-view export has no second root or physical arguments")
    if case["export"]!=REPLACE:
        same((case["raw_old"],case["raw_new"]),(0,0),"Unused selector fields must remain zero")
    return first,second


def classification(case):
    first,second=case_inputs(case);export=case["export"]
    if not (1<=case["first_length"]<=4096 and
            (export!=STREQ or 1<=case["second_length"]<=4096)):
        return "refused-shape"
    names=("first","second") if export==STREQ else ("first",)
    roots={"first":first,"second":second}
    for name in names:
        native.require(case[name+"_offset"]+case[name+"_length"]<=len(roots[name]),
                       "Shape-admitted view must be fully resident")
    a=first[case["first_offset"]:case["first_offset"]+case["first_length"]]
    if b"\0" not in a:return "refused-first-NUL"
    if export==STREQ:
        b=second[case["second_offset"]:case["second_offset"]+case["second_length"]]
        if b"\0" not in b:return "refused-second-NUL"
    return {SKIP:"admitted-skip",TRIM:"admitted-trim",STREQ:"admitted-streq",REPLACE:"admitted-replace"}[export]


def exact_hex(value,message):
    native.require(type(value) is str,message)
    try:raw=bytes.fromhex(value)
    except ValueError as error:raise ValueError(message) from error
    same(raw.hex(),value,message)
    return raw

def public_case(case,control=False):
    fields=set(CASE_FIELDS)
    extras={"variant","wrong_return_code","wrong_first_after_hex","wrong_second_after_hex"} if control else set()
    native.require(type(case) is dict and set(case)==fields|extras,"Unexpected string-utility case fields")
    native.require(type(case["id"]) is str and type(case["family"]) is str,"Case labels must be text")
    native.require(case["export"] in EXPORTS,"Wrong string-utility export")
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
        "return_code","first_after_hex","second_after_hex","original_entries","ordered_stores"},
        "Unexpected independent model result")
    exact_u64(result["return_code"],"Exact model return required")
    first,second=case_inputs(case)
    after0=exact_hex(result["first_after_hex"],"Exact complete first postimage required")
    after1=exact_hex(result["second_after_hex"],"Exact complete second postimage required")
    same((len(after0),len(after1)),(len(first),len(second)),"Model enclosing-root extent differs")
    native.require(type(result["original_entries"]) is int and result["original_entries"] in (0,1),
                   "Exact original entry prediction required")
    category=classification(case);admitted=category.startswith("admitted-")
    same(result["original_entries"],int(admitted),"Entry prediction differs from independent full-root admission")
    stores=result["ordered_stores"]
    native.require(type(stores) is list,"Independent model store list required")
    same(after1.hex(),second.hex(),"Second root is always readonly")
    if not admitted:
        same(result["return_code"],author.HIA_BAD_SHAPE,"Refused views must return adapter shape code")
        same(after0.hex(),first.hex(),"Refusal changed an enclosing root")
        same(stores,[],"Refusal model reported a write")
        return result
    export=case["export"];start=case["first_offset"]
    nul=first[start:start+case["first_length"]].index(0)
    if export in (SKIP,STREQ):
        same(after0.hex(),first.hex(),"Readonly model mutated a root")
        same(stores,[],"Readonly model reported a write")
        if export==SKIP:native.require(result["return_code"]<=nul,"Skip cursor passes original first NUL")
        else:native.require(result["return_code"] in (0,1),"Sysfs equality returns a boolean")
        return result
    same(after0[:start].hex(),first[:start].hex(),"Enclosing prefix outside mutable view changed")
    same(after0[start+nul:].hex(),first[start+nul:].hex(),"Original first-NUL suffix changed")
    root=bytearray(first);positions=[]
    for entry in stores:
        native.require(type(entry) is dict and set(entry)=={"root","offset","allocation_offset","before","after"},
                       "Unexpected independent model store fields")
        same(entry["root"],"first","Only first root is mutable")
        off=entry["offset"];position=entry["allocation_offset"]
        native.require(type(off) is int and type(position) is int and
                       position==start+off and 0<=off<=nul and 0<=position<len(root),
                       "Independent model store outside original bounded string")
        for key in ("before","after"):
            native.require(type(entry[key]) is int and 0<=entry[key]<=255,"Invalid model byte store")
        same(root[position],entry["before"],"Independent store does not observe its predecessor")
        positions.append(off);root[position]=entry["after"]
    same(bytes(root).hex(),after0.hex(),"Independent ordered stores do not yield final complete root")
    if export==TRIM:
        native.require(result["return_code"]<=nul,"Trim cursor passes original first NUL")
        same(len(stores),int(nul!=0),"Nonempty trim has one model zero store; empty has none")
        if stores:same(stores[0]["after"],0,"Trim model store is not zero")
    else:
        same(export,REPLACE,"Unknown mutable export")
        same(result["return_code"],0,"Replacement returns original pointer as offset zero")
        old=case["raw_old"]&255;new=case["raw_new"]&255
        expected_positions=[i for i,value in enumerate(first[start:start+nul]) if value==old]
        same(positions,expected_positions,"Replacement must visit every original eligible position")
        for entry in stores:
            same(entry["before"],old,"Replacement selector differs")
            same(entry["after"],new,"Replacement byte differs from full raw argument low8")
    return result


def linux_observation(observation,word):
    exact_u64(word,"Exact original observation word required")
    return dict(**observation,observations=word,original_entries=word&MASK32,
                observation_upper_word=word>>32)

def guard_pattern(role,side,length):
    native.require(role in ("hia-first","hia-second","linux-first","linux-second") and
                   side in ("left","right") and GUARD_BYTES<=length<=GUARD_BYTES+7,
                   "Invalid guard description")
    seed=hashlib.sha256(("string_util-v1/"+role+"/"+side).encode("ascii")).digest()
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
    pair=dict(first=OwnedBuffer(first,side+"-first",(a-case["first_offset"])%8))
    if case["export"]==STREQ:
        pair["second"]=OwnedBuffer(second,side+"-second",(b-case["second_offset"])%8)
    return pair


def pair_snapshot(pair):
    native.require(set(pair) in ({"first"},{"first","second"}),"Wrong physical root set")
    return {name:value.snapshot() for name,value in pair.items()}


def root_hex(snapshot):
    raw=exact_hex(snapshot["bytes_hex"],"Complete observed allocation hex required")
    begin=snapshot["root_offset"];size=snapshot["root_bytes"]
    native.require(type(begin) is int and type(size) is int and 0<=begin<=len(raw) and
                   0<=size<=len(raw)-begin,"Observed root outside allocation")
    return raw[begin:begin+size].hex()

def physical_arguments(case,before):
    expected={"first","second"} if case["export"]==STREQ else {"first"}
    same(sorted(before),sorted(expected),"Physical roots differ from selected signature")
    args=[before["first"]["root_address"]+case["first_offset"],case["first_length"]]
    if case["export"]==STREQ:
        args.extend([before["second"]["root_address"]+case["second_offset"],case["second_length"]])
    elif case["export"]==REPLACE:
        args.extend([case["raw_old"],case["raw_new"]])
    for value in args:exact_u64(value,"Exact full physical argument required")
    return args


def verify_memory(observation,case,index,side,first_after_hex,second_after_hex):
    native.require(type(observation) is dict and set(observation)=={"before","after"},"Unexpected memory observation")
    first,second=case_inputs(case)
    final0=exact_hex(first_after_hex,"Complete expected first root required")
    final1=exact_hex(second_after_hex,"Complete expected second root required")
    a,b=alignment_pair(index);before=observation["before"]
    names=("first","second") if case["export"]==STREQ else ("first",)
    native.require(type(before) is dict and set(before)==set(names),"Missing or fabricated physical roots")
    initial_roots={"first":first,"second":second};final_roots={"first":final0,"second":final1}
    alignments={"first":(a-case["first_offset"])%8,"second":(b-case["second_offset"])%8}
    wanted_before={};wanted_after={}
    for name in names:
        initial=initial_roots[name];final=final_roots[name];address=before[name]["address"]
        wanted_before[name]=snapshot_value(address,initial,side+"-"+name,alignments[name],initial)
        wanted_after[name]=snapshot_value(address,initial,side+"-"+name,alignments[name],final)
    same(observation,dict(before=wanted_before,after=wanted_after),
         "Complete allocations, enclosing roots, alignment, guards or bytes differ")
    arguments=physical_arguments(case,wanted_before)
    same(arguments[0]%8,a,"Actual first ABI pointer alignment differs")
    if case["export"]==STREQ:
        same(arguments[2]%8,b,"Actual second ABI pointer alignment differs")
    else:same(final1.hex(),"","Single-view call fabricated a second output")
    return arguments


def verify_disjoint(hia,linux):
    spans=[];names=set(hia["buffers"]["before"])
    native.require(names in ({"first"},{"first","second"}),"Wrong HIA physical roots")
    same(sorted(linux["buffers"]["before"]),sorted(names),"Wrong original C physical roots")
    for observation in (hia,linux):
        for item in observation["buffers"]["before"].values():
            start=item["address"];end=start+item["allocation_bytes"];spans.append((start,end))
    same(len(spans),2*len(names),"Independent allocation count differs")
    spans.sort()
    native.require(all(left[1]<=right[0] for left,right in zip(spans,spans[1:])),
                   "Actual roots or HIA/reference allocations overlap")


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
    same(native.sha(Path(reference_check.__file__).read_bytes()),REFERENCE_CHECK_SHA256,
         "Frozen original-reference checker changed")
    same(native.sha(HOST_LOCK.read_bytes()),HOST_LOCK_SHA256,"Frozen host reference lock changed")
    same(strict(LOCK.read_bytes()),author.source_lock(),"Original source lock differs from deterministic author")
    files,host=reference_check.reference_files()
    same(len(files),13,"Exactly thirteen original C compile dependencies required")
    same(host["required_actual_C_dependency_files"],sorted(files),"Frozen C dependency membership differs")
    same(host["compile_environment"],REFERENCE_ENV,"Frozen C environment differs")
    same(host["required_compile_flags"],REFERENCE_FLAGS,"Frozen C flags differ")
    same(host["compile_recipe_suffix"],REFERENCE_SUFFIX,"Frozen C recipe suffix differs")
    same(host["expected_exports"],list(ORACLE_NAMES),"Original C export order differs")
    same(host["expected_undefined_imports"],[],"Original C imports are forbidden")
    same(reference_check.EXPORTS,ORACLE_NAMES,"Reference checker export signatures differ")
    same(reference_check.FLAGS,REFERENCE_FLAGS,"Reference checker flags differ")
    same(reference_check.ENVIRONMENT,REFERENCE_ENV,"Reference checker environment differs")
    same(reference_check.SUFFIX,REFERENCE_SUFFIX,"Reference checker recipe differs")
    same(host["original_strreplace_mutates_actual_caller_root"],True,"Replacement target root changed")
    same(host["per_original_C_load_store_trace_claimed"],False,"No per-store C instrumentation is performed")
    return files


def reference_argv(compiler,output):
    suffix=[value.replace("{output}",str(output)) for value in REFERENCE_SUFFIX]
    return [str(compiler),*REFERENCE_FLAGS,*suffix]

def bind_reference(library):
    for export in EXPORTS:
        function=getattr(library,ORACLE_MAP[export])
        kinds=[C.c_void_p,C.c_uint64]
        if export==STREQ:kinds.extend([C.c_void_p,C.c_uint64])
        elif export==REPLACE:kinds.extend([C.c_uint64,C.c_uint64])
        function.argtypes=kinds;function.restype=C.c_uint64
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
    same(resolved,expected,"Actual C dependency set differs from the 13 retained inputs")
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
    receipt=dict(schema="heptakernel.linux-string-util-host-oracle.v1",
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
    path=output/"linux-string-util.so";parsed=inspect_reference(path)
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
                second_after_hex=root_hex(after["second"]) if "second" in after else "",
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
        actual=physical_arguments(row,roots);alignment=str(actual[0]%8)
        if row["export"]==STREQ:alignment+="/"+str(actual[2]%8)
        alignments[row["export"]+"/"+alignment]+=1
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
        if export==STREQ:
            observed={int(key.rsplit("/",1)[1]) for key in summary["observed_ABI_alignments"]
                      if key.startswith(export+"/")}
            same(sorted(observed),list(range(8)),"Incomplete actual second ABI alignments")
    return summary


def counts_summary(ordinary,control_rows,owned,protected):
    same(len(control_rows),3,"Incomplete incorrect implementation observations")
    same(owned["catalog_reuse_groups"],6,"Incomplete fixed same-allocation group schedule")
    same(owned["catalog_reuse_calls"],21,"Incomplete fixed catalog reuse schedule")
    same(owned["reuse_calls"],21,"Incomplete complete reuse schedule")
    same(owned["between_call_update_events"],6,"Incomplete explicit caller update schedule")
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
                catalog_reuse_groups=owned["catalog_reuse_groups"],catalog_reuse_calls=owned["catalog_reuse_calls"],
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
                saved_catalog_reuse_groups=owned["catalog_reuse_groups"],saved_catalog_reuse_calls=owned["catalog_reuse_calls"],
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
                static_builds_recomputed=4,static_export_paths_recomputed=16,original_C_dependency_files=13,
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
