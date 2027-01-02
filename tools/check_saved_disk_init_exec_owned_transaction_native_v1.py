#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independently read the complete owned-input exec native composition evidence.

This reader checks every source/profile/artifact, rebinds complete original ELF
text and metadata, reruns the unchanged read-only stack decoder, and reconstructs
all 645840 bytes after every actual native call. It invokes no HIA compiler,
native gate, native subject, or guest. Updated-identity corruption controls must
reach and fail the semantic byte/status checks.
"""
from __future__ import annotations
import argparse
from contextlib import contextmanager
import copy
import json
import mmap
from pathlib import Path
import shutil
import struct
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit("Saved owned exec evidence requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/"tools"),str(ROOT/"tests")]
import run_disk_init_exec_owned_transaction_native_v1 as native
import disk_init_exec_owned_transaction_reference_v1 as reference
import author_disk_init_exec_owned_transaction_v1 as author

SCHEMA = "heptakernel.disk-init-exec-owned-transaction-saved.v1"
require,sha,same_json = native.require,native.sha,native.same_json
identity,write_json = native.identity,native.write_json
reader = native.retained_reader
CONTROLS = (
    ("prepare-status-high32","one-arena-complete",0,"word",2,65536+24,1<<32),
    ("premature-phase-two","one-arena-complete",0,"word",2,96,2),
    ("joint-frame-selection","one-arena-complete",0,"flip",2,128,None),
    ("bound-private-page","one-arena-complete",0,"flip",2,24576+73,None),
    ("shadow-pt-tail","one-arena-complete",0,"flip",2,57343,None),
    ("pending-metadata","one-arena-complete",1,"flip",2,65600+63,None),
    ("terminal-anonymous-bank","one-arena-complete",1,"flip",2,81984+128,None),
    ("abort-official-metadata","explicit-private-abort",2,"flip",1,4096+64,None),
    ("abort-capture-ready","explicit-private-abort",2,"word",2,123040,1),
    ("post-handoff-abort-accepted","post-handoff-abort-refused",3,"status",0,0,0),
    ("full-width-raw-frame","high-syscall-number-full-frame",0,"flip",2,132096+390080+119,None),
    ("failed-rollback-lost-authority","control-binder-refusal-stale-pmm-retains-lease",0,"word",2,96,0),
)


def file_bytes(path,expected=None):
    raw,observed = reader.read_file(Path(path))
    if expected is not None:
        same_json(observed,expected,("complete file identity",str(path)))
    return raw


def file_json(path,expected=None):
    return reader.checked_json(file_bytes(path,expected))


def roots(raw):
    require(len(raw) == sum(reference.ROOT_BYTES),"complete three-root dump extent")
    result = []
    at = 0
    for size in reference.ROOT_BYTES:
        result.append(raw[at:at+size])
        at += size
    return tuple(result)


def semantic_bytes(actual,expected,label):
    require(type(actual) is bytes and type(expected) is bytes,"byte oracle types")
    if actual != expected:
        first = next((i for i,(a,b) in enumerate(zip(actual,expected)) if a != b),
                     min(len(actual),len(expected)))
        raise AssertionError(("semantic complete bytes",label,first,len(actual),len(expected)))


def verify_sources(report,run):
    same_json(report["ownership_provider"],native.compact_owner.source_binding(),
              "complete constant-only owner source equivalence and new identity")
    paths = native.input_paths()
    expected = native.manifest(paths)
    same_json(report["source_inputs"],expected,"complete current repository source closure")
    saved = set()
    for path in (run/"inputs").rglob("*"):
        require(not path.is_symlink(),"no frozen source symlink")
        if path.is_file():
            saved.add(path.relative_to(run/"inputs").as_posix())
    require(saved == set(expected),"exact frozen source file inventory")
    for name,row in expected.items():
        raw = file_bytes(run/"inputs"/name)
        observed = identity(run/"inputs"/name)
        same_json({k:v for k,v in observed.items() if k!="path"},row,"frozen source identity")
        semantic_bytes(raw,(ROOT/name).read_bytes(),("unchanged complete source",name))
    return expected


def verify_gate(graph,specs,compilers):
    directory = Path(graph["directory"])
    objects = graph["objects"]
    require(set(objects) == set(native.ROLES),"complete graph object inventory")
    raws = []
    for spec in specs:
        row = objects[spec["role"]]
        compiler = compilers[spec["profile"]]
        require(row["profile"] == spec["profile"] and row["compiler_path"] == compiler["path"]
                and row["compiler_sha256"] == compiler["sha256"]
                and type(row["empty_PATH_identical_compiles"]) is int
                and row["empty_PATH_identical_compiles"] == 2,"original exact compiler selection")
        same_json(row["compiler_argv"],[compiler["path"]],"original compiler argv")
        same_json(row["compiler_environment"],{"PATH":""},"original compiler environment")
        obj = Path(row["path"])
        raw = file_bytes(obj)
        semantic_bytes(file_bytes(obj.with_suffix(".hepta")),spec["source"],"complete compiled HIA source")
        for generation in range(2):
            semantic_bytes(file_bytes(obj.with_name(obj.stem+f".compile-{generation}.stdout")),raw,
                           "both original compiler stdout objects")
            require(file_bytes(obj.with_name(obj.stem+f".compile-{generation}.stderr")) == b"",
                    "empty original compiler stderr")
        native.object_binding(row,spec)
        raws.append(raw)
    bundle = bytearray(b"HIALVS01"+struct.pack("<Q",22))
    offset = 16+16*22
    for raw in raws:
        bundle.extend(struct.pack("<QQ",offset,len(raw)))
        offset += len(raw)
    bundle = bytes(bundle)+b"".join(raws)
    semantic_bytes(file_bytes(directory/"bundle.bin"),bundle,"complete sealed original gate input")
    admission = graph["admission"]
    gate = admission["prelink"]
    answer,workspace = file_bytes(directory/"gate-output.bin"),file_bytes(directory/"gate-workspace.bin")
    require(len(answer) == 256 and len(workspace) == 65536 and answer[:8] == b"HIALVO01" and
            struct.unpack_from("<3Q",answer,8) == (22,53,28) and answer[208:] == bytes(48),
            "complete original native gate output")
    order = list(struct.unpack_from("<22Q",answer,32))
    require(sorted(order) == list(range(22)),"complete native topological permutation")
    same_json(gate["order"],order,"native gate order receipt")
    for key,value in dict(code=0,objects=22,records=53,relocations=28,object_capacity=24,
                         output_bytes=256,linux_memfd_seals=15).items():
        require(type(gate[key]) is int and gate[key] == value,("native gate integer field",key))
    for key in ("selected_by_object_count","immutable_link_inputs","complete_readonly_input_unchanged"):
        require(gate[key] is True,("original gate historical observation",key))
    same_json(gate["admitted_object_sha256"],[sha(raw) for raw in raws],"exact sealed object bytes")
    require((gate["input_sha256"],gate["output_sha256"],gate["workspace_sha256"]) ==
            (sha(bundle),sha(answer),sha(workspace)),"all complete gate binary identities")
    lock_path = ROOT/"compatibility/hia-view-prelink24-lock.json"
    lock_raw = file_bytes(lock_path)
    lock = reader.checked_json(lock_raw)
    for path,digest in lock["preserved_inputs"].items():
        require(sha(file_bytes(ROOT/path)) == digest,("preserved original gate input",path))
    source = file_bytes(ROOT/lock["source"])
    semantic_bytes(file_bytes(directory/"gate.hepta"),source,"complete locked original native gate")
    gate_raw = file_bytes(directory/"gate.o")
    semantic_bytes(file_bytes(directory/"gate.stdout"),gate_raw,"complete gate compiler stdout")
    require(file_bytes(directory/"gate.stderr") == b"","empty gate compiler stderr")
    original = reader.elf(gate_raw)
    shared = reader.elf(file_bytes(directory/"gate.so"))
    text = original["sections"][".text"]["data"]
    semantic_bytes(shared["sections"][".text"]["data"],text,"complete compiled/linked original gate text")
    require(sha(source) == lock["source_sha256"] and sha(gate_raw) == lock["object_sha256"]
            and sha(text) == lock["text_sha256"] and compilers["core"]["sha256"] == lock["compiler_sha256"],
            "complete pinned Core/native gate binding")
    expected_gate = dict(source_sha256=sha(source),object_sha256=sha(gate_raw),
        loaded_complete_text_sha256=sha(text),loaded_complete_text_unchanged=True,
        compiler_sha256=compilers["core"]["sha256"],undefined_symbols=[],
        profile=lock["profile"],lock_sha256=sha(lock_raw),object_capacity=24,
        abi_record_capacity=1024,output_bytes=256,workspace_bytes=65536,
        original_16_object_gate_and_locks_unchanged=True)
    same_json(gate["native_gate"],expected_gate,"unchanged original native gate complete receipt")
    require(gate["profile"] == lock["profile"],"unchanged gate profile")
    linked = admission["linked"]
    library = directory/"linked"/(reference.OWNED+".so")
    require(linked["path"] == str(library),"exact original linked path")
    raw = file_bytes(library)
    require(sha(raw) == linked["shared_sha256"],"complete shared object identity")
    full = native.full_text(objects,specs,library)
    same_json(full,graph["full_text"],"all relocated ordinary object text and complete metadata")
    same_json(full["bindings"],linked["bindings"],"original complete observer bindings")
    require(linked["complete_loaded_text_unchanged"] is True
            and linked["admitted_objects_match_linked_objects"] is True
            and linked["ctypes_result_bits"] == 64 and type(linked["ctypes_result_bits"]) is int
            and linked["native_observations"] == [] and linked["undefined_symbols"] == [],
            "original full-text observation did not substitute subject calls")
    dump = directory/"loaded-text.bin"
    parsed = reader.elf(raw)
    semantic_bytes(file_bytes(dump),parsed["sections"][".text"]["data"],
                   "whole saved actual loaded subject text")
    expected_image = dict(shared=identity(library),loaded_text=identity(dump),
        text_bytes=parsed["sections"][".text"]["size"],
        text_sha256=sha(parsed["sections"][".text"]["data"]),result_bits=64,
        public_entries=[reference.OWNED,reference.ABORT,reference.TABLES,reference.HANDOFF],
        whole_text_observed=True)
    same_json(graph["loaded_image"],expected_image,"complete original loaded image identity")
    # The original decoder runs only over complete recorded ordinary text.
    # No saved flags or stored bound stand in for this fresh strict analysis.
    stack = native.measure_stack(library)
    same_json(stack,graph["stack"],"fresh strict complete transitive stack proof")
    return dict(objects=22,abi_records=53,external_rel32=28,public_exports=30,
                complete_native_gate_verified=True,complete_metadata_verified=True,
                complete_text_sha256=full["complete_text_sha256"],
                required_stack_bytes=stack["required_stack_bytes"])


def memory_expected(initial,after,index):
    size = ((len(initial)+64+mmap.PAGESIZE-1)//mmap.PAGESIZE)*mmap.PAGESIZE
    offset = size-len(initial)
    before = bytes([0xB1+index])*offset+initial
    observed = bytes([0xB1+index])*offset+after
    return dict(logical_bytes=len(initial),mapped_bytes=size,readonly_mapping=index == 0,
        initial_complete_mapping_sha256=sha(before),observed_complete_mapping_sha256=sha(observed),
        expected_complete_mapping_sha256=sha(observed),complete_mapping_matches=True,
        canaries_unchanged=True,exact_logical_end_has_prot_none_page=True)


def inspect_case(case,directory,receipt):
    """Semantic entry shared by original saved replay and re-identified controls."""
    require(receipt["name"] == case.name and receipt["status"] == "PASS"
            and receipt["source_fault"] == case.fault,"case identity and original graph")
    same_json(receipt["planned"],reference.describe(case),"independent full original plan")
    expected = reference.sequence(case)
    require(len(receipt["steps"]) == len(expected),"complete original native transitions")
    allocations = receipt["root_allocations"]
    require(len(allocations) == 3,"complete original allocations")
    addresses = []
    for index,(row,size) in enumerate(zip(allocations,reference.ROOT_BYTES,strict=True)):
        require(type(row["address"]) is int and type(row["mapped_base"]) is int and
                type(row["mapped_bytes"]) is int and type(row["bytes"]) is int and row["bytes"] == size,
                "original root extent types")
        expected_size = ((size+64+mmap.PAGESIZE-1)//mmap.PAGESIZE)*mmap.PAGESIZE
        require(row["mapped_bytes"] == expected_size and row["mapped_base"] > 0
                and row["mapped_base"]%mmap.PAGESIZE == 0
                and row["address"] == row["mapped_base"]+expected_size-size,
                "full original guarded allocation geometry")
        require(row["readonly"] is (index == 0) and row["guard_end"] is True,
                "original immutable raw root and inaccessible logical ends")
        addresses.append(row["address"])
    spans = [(at,at+size) for at,size in zip(addresses,reference.ROOT_BYTES,strict=True)]
    require(all(a[1] <= b[0] or b[1] <= a[0] for i,a in enumerate(spans) for b in spans[i+1:]),
            "complete actual original root intervals disjoint")
    initial,_ = reference.fixture(case)
    previous = None
    seen = {}
    for index,(row,want) in enumerate(zip(receipt["steps"],expected,strict=True)):
        require(row["action"] == want["action"] and row["export"] == want["export"]
                and row["status"] == "PASS","complete native call identity")
        require(row["subject_call_started"] is True and row["subject_call_returned"] is True,
                "actual original call returned")
        require(type(row["actual_status"]) is int and row["actual_status"] == want["result"],
                ("semantic full-width return",case.name,index,row["actual_status"],want["result"]))
        expected_current = seen["owned"] if want["action"].startswith("tables") else None
        same_json(row["current_return"],expected_current,"actual current caller return propagated unchanged")
        same_json(row["lengths"],want["lengths"],"actual descriptor extent plan")
        same_json(row["actual_root_addresses"],addresses,"same original allocations at every call")
        step = directory/f'{index:02d}-{want["action"]}'
        before = roots(file_bytes(step/"roots-before.bin",row["before"]))
        after = roots(file_bytes(step/"roots-after.bin",row["after"]))
        for root,(actual,wanted) in enumerate(zip(before,want["before"],strict=True)):
            semantic_bytes(actual,wanted,(case.name,index,"before",root))
        for root,(actual,wanted) in enumerate(zip(after,want["after"],strict=True)):
            semantic_bytes(actual,wanted,(case.name,index,"after",root))
        if previous is not None:
            require(before == previous,"actual consecutive roots not replaced or reset")
        same_json(row["complete_roots_and_mappings"],
                  [memory_expected(a,b,i) for i,(a,b) in enumerate(zip(initial,after,strict=True))],
                  "all complete original memory mappings and canaries")
        same_json(row["actual_observation_words"],[reference.word(after[2],65536+8*i) for i in range(8)],
                  "all eight actual current-observation words")
        require(type(row["actual_lease_phase"]) is int and row["actual_lease_phase"] == reference.word(after[2],96),
                "actual sole authoritative lease stage")
        require(row["actual_context_metadata_sha256"] == sha(after[1][4096:8192])
                and row["complete_independent_bytes_matched"] is True,"all official PMM bytes")
        seen[want["action"]] = row["actual_status"]
        previous = after
    require(receipt["all_roots_continuously_owned"] is True and receipt["no_host_writes_between_calls"] is True
            and receipt["native_return_not_inferred_from_observation"] is True,
            "original native consumer's uninterrupted ownership")
    require(type(receipt["actual_subject_calls"]) is int and receipt["actual_subject_calls"] == len(expected)
            and type(receipt["whole_buffers_compared_bytes"]) is int
            and receipt["whole_buffers_compared_bytes"] == 645840,"complete native call and byte counts")
    return dict(name=case.name,calls=len(expected),semantic_all_bytes_reconstructed=True,
                current_status_full_width=True,actual_prior_allocations_and_returns_bound=True)


def make_control(control,source,destination):
    label,case_name,index,kind,root,offset,value = control
    case = next(case for case in reference.cases() if case.name == case_name)
    original = file_json(source/"receipt.json")
    receipt = copy.deepcopy(original)
    destination.mkdir()
    for number,row in enumerate(receipt["steps"]):
        stepname = f'{number:02d}-{row["action"]}'
        target = destination/stepname
        target.mkdir()
        for key,suffix in (("before","before"),("after","after")):
            raw = file_bytes(source/stepname/("roots-"+suffix+".bin"))
            path = target/("roots-"+suffix+".bin")
            path.write_bytes(raw)
            row[key] = identity(path)
    row = receipt["steps"][index]
    if kind == "status":
        row["actual_status"] = value
    else:
        path = Path(row["after"]["path"])
        raw = bytearray(file_bytes(path))
        at = sum(reference.ROOT_BYTES[:root])+offset
        if kind == "word":
            struct.pack_into("<Q",raw,at,value)
        else:
            require(kind == "flip","known semantic corruption")
            raw[at] ^= 1
        path.write_bytes(raw)
        row["after"] = identity(path)
        after = roots(bytes(raw))
        initial,_ = reference.fixture(case)
        row["complete_roots_and_mappings"] = [
            memory_expected(a,b,i) for i,(a,b) in enumerate(zip(initial,after,strict=True))]
        row["actual_observation_words"] = [reference.word(after[2],65536+8*i) for i in range(8)]
        row["actual_lease_phase"] = reference.word(after[2],96)
        row["actual_context_metadata_sha256"] = sha(after[1][4096:8192])
    write_json(destination/"receipt.json",receipt)
    # All copied artifact paths and all modified bytes are bound to fresh IDs.
    identities = native.artifacts(destination)
    write_json(destination/"updated-artifact-identities.json",identities)
    return case,receipt


def run_controls(run,output):
    rows = []
    directory = output/"semantic-controls"
    directory.mkdir()
    for control in CONTROLS:
        label,case_name,*_ = control
        target = directory/label
        case,receipt = make_control(control,run/"cases"/case_name,target)
        entered = False
        try:
            entered = True
            inspect_case(case,target,receipt)
        except AssertionError as error:
            reason = str(error)
            require("semantic full-width return" in reason or "semantic complete bytes" in reason,
                    ("control rejected before semantic oracle",label,reason))
            row = dict(name=label,status="PASS",rejected=True,semantic_reader_entries=1,
                       updated_artifact_identities=True,reason=reason,
                       receipt=identity(target/"receipt.json"))
            rows.append(row)
            write_json(target/"control-result.json",row)
        else:
            raise AssertionError(("semantic corruption was accepted",label,entered))
    require(len(rows) == 12,"entire updated-identity semantic control matrix")
    return rows


@contextmanager
def data_only(commands):
    active = [True]
    decoder = Path(shutil.which("objdump") or "").resolve()
    def audit(event,args):
        if not active[0]:
            return
        if event.startswith("ctypes."):
            raise AssertionError(("saved replay must not load or invoke native subjects",event))
        if event == "subprocess.Popen":
            executable,argv,cwd,env = args
            path = Path(executable)
            resolved = path.resolve() if path.is_absolute() else Path(shutil.which(str(path)) or "").resolve()
            require(resolved == decoder,"saved reader permits only original read-only objdump")
            commands.append(dict(executable=str(resolved),argv=list(argv),
                                 cwd=None if cwd is None else str(cwd),tool=identity(decoder)))
    sys.addaudithook(audit)
    try:
        yield
    finally:
        active[0] = False


def verify(report_path,output):
    original_id = identity(report_path)
    report = file_json(report_path,original_id)
    run = Path(report["output"])
    require(report_path == run/"report.json" and report["schema"] == native.SCHEMA and report["status"] == "PASS",
            "original successful owned-input native report")
    require(report["source_root"] == str(ROOT),"exact frozen source root")
    source_ids = verify_sources(report,run)
    same_json(native.artifacts(run),report["artifacts"],"complete original artifact inventory")
    qualification = native.restored.verify(Path(report["toolchain_report"]["path"]).parent)
    same_json(qualification,report["toolchain_restoration"],"all 13 original compiler profile identities")
    file_bytes(Path(report["toolchain_report"]["path"]),report["toolchain_report"])
    same_json(native.tool_identities(),report["tools"],"actual Python/linker/decoder tool identities")
    counts = native.execution_counts(report)
    same_json(counts,report["execution_counts"],"actual original compile/gate/native counts")
    for row in report["commands"]+report["native_library_loads"]:
        origin = row["origin"]
        path = Path(origin["source"]["path"])
        require(path.is_relative_to(ROOT) and path.relative_to(ROOT).as_posix() in source_ids,
                "audited operation bound to original source closure")
        raw = file_bytes(path,origin["source"])
        require(type(origin["line"]) is int and 1 <= origin["line"] <= len(raw.splitlines())
                and isinstance(origin["function"],str) and origin["function"],"complete original source call site")
    specs = native.source_rows()
    same_json([{k:v for k,v in spec.items() if k!="source"} for spec in specs],report["source_graph"],
              "complete independently regenerated source graph")
    same_json(report["objects"],report["graphs"]["primary"]["objects"],"same original primary objects")
    require(set(report["graphs"]) == {"primary",*author.FAULTS},"primary and both explicit source controls")
    graphs = {}
    for label in ("primary",*author.FAULTS):
        graph = report["graphs"][label]
        fault = None if label == "primary" else label
        require(graph["source_fault"] == fault and graph["ordinary_only"] is True
                and graph["runtime_qualified"] is False,"exact graph scope")
        require(graph["directory"] == str(run/("graph-"+label)),"exact original graph directory")
        graphs[label] = verify_gate(graph,native.source_rows(fault),qualification["compilers"])
    plan = file_json(run/"reference-plan.json")
    same_json(plan,dict(schema=native.SCHEMA+".plan",summary=reference.summary(),
                       cases=[reference.describe(case) for case in reference.cases()]),
              "complete independent reference plan")
    same_json(report["reference_summary"],reference.summary(),"independent full matrix counts")
    require(len(report["cases"]) == 21,"complete original case matrix")
    cases = []
    for case,row in zip(reference.cases(),report["cases"],strict=True):
        require(row["name"] == case.name and row["graph"] == (case.fault or "primary") and row["status"] == "PASS",
                "complete original case ordering")
        directory = run/"cases"/case.name
        path = directory/"receipt.json"
        receipt = file_json(path,row["receipt"])
        result = inspect_case(case,directory,receipt)
        require(type(row["actual_subject_calls"]) is int and row["actual_subject_calls"] == result["calls"],
                "original actual subject call count")
        cases.append(result)
    require(sum(row["calls"] for row in cases) == report["actual_subject_calls"] == 55,
            "all 55 actual native calls replayed")
    for key in ("ordinary_composition_qualified","current_owned_input_caller_qualified",
                "terminal_tables_component_qualified","complete_645840_byte_roots_compared_after_every_call",
                "complete_inputs_tools_objects_loaded_text_unchanged",
                "native_handoff_is_allocation_transfer_not_hardware_publication"):
        require(report[key] is True,("original completed scope",key))
    for key in ("runtime_qualified","default_runtime_adopted","production_user_pointer_capture_qualified",
                "physical_materializer_composition_qualified"):
        require(report[key] is False,("explicit unqualified scope",key))
    require(report["guest_executions"] == report["physical_frame_accesses"] == report["hardware_publications"] == 0
            and report["full_linux_acceptance"] == "HOLD","no simulated native-to-hardware promotion")
    controls = run_controls(run,output)
    require(identity(report_path) == original_id,"original native report unchanged")
    same_json(native.manifest(native.input_paths()),source_ids,"entire source closure unchanged after replay")
    same_json(native.artifacts(run),report["artifacts"],"all original artifacts unchanged after controls")
    return dict(schema=SCHEMA,status="PASS",output=str(output),original_report=original_id,
        recorded_execution_counts=counts,graphs=graphs,cases=cases,semantic_controls=controls,
        new_hia_compiler_invocations=0,new_native_gate_calls=0,new_native_subject_calls=0,
        new_guest_executions=0,current_loaded_memory_observed=False,
        saved_loaded_memory_bytes_completely_verified=True,
        source_interpreter_used=False,semantic_all_root_bytes_reconstructed=True,
        original_report_and_artifacts_unchanged=True,runtime_qualified=False,
        production_user_capture_qualified=False,physical_materializer_composition_qualified=False,
        full_linux_acceptance="HOLD")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report",type=Path,required=True)
    parser.add_argument("--output",type=Path,required=True)
    args = parser.parse_args()
    require(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode,"use python3 -I -S -B")
    require(args.report.is_absolute() and args.output.is_absolute(),"absolute source report and fresh output")
    path = args.report.resolve(strict=True)
    output = args.output.resolve()
    require(not output.exists() and output != ROOT and ROOT not in output.parents
            and path.parent not in output.parents,"separate fresh saved evidence directory")
    output.mkdir(parents=True)
    result = dict(schema=SCHEMA,status="FAIL",output=str(output))
    commands = []
    try:
        with data_only(commands):
            result = verify(path,output)
        result["new_readonly_disassembler_commands"] = commands
        result["new_readonly_disassembler_command_count"] = len(commands)
    except BaseException as error:
        result.update(error=repr(error),new_readonly_disassembler_commands=commands)
        raise
    finally:
        write_json(output/"report.json",result)
    print(json.dumps(dict(schema=result["schema"],status=result["status"],
                         original_native_calls=55,semantic_controls=12,new_native_subject_calls=0,
                         new_readonly_disassembler_commands=len(commands)),sort_keys=True))


if __name__ == "__main__":
    main()
