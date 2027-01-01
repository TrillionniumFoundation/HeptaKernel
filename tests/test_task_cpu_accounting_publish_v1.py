#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute and replay complete three-object CPU/accounting publication graphs."""
from __future__ import annotations
import argparse
import copy
import ctypes
import json
import os
from pathlib import Path
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit("CPU-publication qualification requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import task_cpu_accounting_publish_v1_build_support as build
import task_cpu_accounting_publish_v1_oracle as oracle

SCHEMA = "heptakernel.task-cpu-accounting-publish-host.v1"
GUARD = 64
EXPORTS = {"publish":build.author.EXPORTS[0],
           "cpu_init":build.author.cpu.EXPORTS[0],"cpu_update":build.author.cpu.EXPORTS[1],
           "accounting_init":build.author.accounting.EXPORTS[0],
           "accounting_publish":build.author.accounting.EXPORTS[1]}
READ_INPUTS={"cpu_config","cpu_update","accounting_config","accounting_request","request"}
PARAMETERS = {row["name"]:row["parameters"] for path in
    (build.ABI,ROOT/"compatibility/task-cpu-intervals-v1-abi.json",ROOT/"compatibility/task-accounting-owner-abi.json")
    for row in json.loads(path.read_bytes())["exports"]}
assert {name:tuple(PARAMETERS[symbol]) for name,symbol in EXPORTS.items()}==oracle.PARAMETERS
sha = build.sha
identity = build.identity


def guard_bytes(seed, side):
    return bytes((seed * 13 + side * 97 + index * 7) & 255 for index in range(GUARD))


class Allocation:
    def __init__(self, raw, seed):
        self.seed = seed
        self.size = len(raw)
        self.initial_left = guard_bytes(seed, 0)
        self.initial_right = guard_bytes(seed, 1)
        self.storage = ctypes.create_string_buffer(self.initial_left + raw + self.initial_right,
                                                   GUARD + len(raw) + GUARD)
        self.address = ctypes.addressof(self.storage) + GUARD

    def envelope(self):
        return ctypes.string_at(ctypes.addressof(self.storage), GUARD + self.size + GUARD)

    def payload(self):
        return ctypes.string_at(self.address, self.size)

    def replace(self, raw):
        assert len(raw) == self.size
        self.check()
        ctypes.memmove(self.address, raw, self.size)
        self.check()

    def check(self):
        raw = self.envelope()
        assert raw[:GUARD] == self.initial_left and raw[-GUARD:] == self.initial_right


def load_library(path):
    library = ctypes.CDLL(str(Path(path).resolve()))
    functions = {}
    for name, symbol in EXPORTS.items():
        function = getattr(library, symbol)
        function.argtypes = [item for _ in oracle.SIZES[name] for item in (ctypes.c_void_p, ctypes.c_size_t)]
        function.restype = ctypes.c_uint64
        functions[name] = function
    parsed = build.elf(Path(path).read_bytes())
    text = parsed["sections"][".text"]
    first = build.EXPORTS[0]
    base = ctypes.cast(functions["publish"], ctypes.c_void_p).value - parsed["symbols"][first]["value"]
    actual = ctypes.string_at(base + text["address"], text["size"])
    assert actual == text["data"]
    return library, functions, (base + text["address"], text["size"]), actual


def observe(functions, name, roots, declared, label, journal):
    before = [root.envelope() for root in roots]
    arguments = [item for root, size in zip(roots, declared, strict=True) for item in (root.address, size)]
    status = int(functions[name](*arguments))
    after = [root.envelope() for root in roots]
    row = dict(label=label, entry=name, declared=list(declared),
               addresses=[root.address for root in roots], seeds=[root.seed for root in roots],
               payload_sizes=[root.size for root in roots],
               before_envelopes=[raw.hex() for raw in before],
               after_envelopes=[raw.hex() for raw in after], observed_status=status)
    # Persist actual before/after bytes before any mathematical acceptance check.
    journal.write(json.dumps(row,sort_keys=True)+"\n")
    journal.flush()
    os.fsync(journal.fileno())
    return row


def verify_observation(row, name, label, expected_before, declared, *, control_role=None, forced_success_status=0):
    assert row["label"] == label and row["entry"] == name
    assert row["declared"] == list(declared)
    assert len(row["addresses"]) == len(row["seeds"]) == len(row["payload_sizes"]) == len(expected_before)
    spans = []
    for address, size in zip(row["addresses"], row["payload_sizes"], strict=True):
        assert type(address) is int and 0 < address < (1 << 64)
        spans.append((address-GUARD, address+size+GUARD))
    spans.sort()
    assert all(a[1] <= b[0] for a, b in zip(spans, spans[1:]))
    before = [bytes.fromhex(raw) for raw in row["before_envelopes"]]
    after = [bytes.fromhex(raw) for raw in row["after_envelopes"]]
    assert len(before) == len(after) == len(expected_before)
    actual_before = []
    actual_after = []
    for index, (left, right, seed, size) in enumerate(zip(before, after, row["seeds"], row["payload_sizes"], strict=True)):
        assert type(seed) is int and seed >= 0
        assert size == len(expected_before[index])
        assert len(left) == len(right) == size + 2 * GUARD
        assert left[:GUARD] == right[:GUARD] == guard_bytes(seed, 0)
        assert left[-GUARD:] == right[-GUARD:] == guard_bytes(seed, 1)
        actual_before.append(left[GUARD:-GUARD])
        actual_after.append(right[GUARD:-GUARD])
        if PARAMETERS[EXPORTS[name]][index] == "readbuf":
            assert left == right
    assert tuple(actual_before) == tuple(expected_before)
    expected_status, expected_roots = oracle.predict(name, actual_before, declared, control_role=control_role, forced_success_status=forced_success_status)
    assert type(row["observed_status"]) is int and 0 <= row["observed_status"] < (1 << 64)
    assert row["observed_status"] == expected_status
    assert tuple(actual_after) == expected_roots
    return tuple(actual_after)



def scope():
    return dict(guest_executions=0,actual_current_authority_authenticated=False,
                hardware_clock_connected=False,ordinary_CPU_accounting_publication=True,
                producer_freshness_authenticated=False,real_process_cpu_time=False,
                default_runtime_integrated=False,syscall_complete=False,full_linux_acceptance="HOLD")

def native(output,core_compiler,disjoint_compiler_dir):
    output=Path(output).resolve();output.mkdir(exist_ok=False)
    built=build.build(output/"build",core_compiler=core_compiler,disjoint_compiler_dir=disjoint_compiler_dir)
    report=dict(schema=SCHEMA,status="FAIL",output=str(output),
                build_report=identity(output/"build/report.json"),ordinary=[],histories=[],controls=[],
                actual_native_calls=0,**scope())
    library_path=Path(built["shared_library"]["path"]);report["library"]=identity(library_path)
    library,functions,text_region,loaded=load_library(library_path)
    libraries=[library]
    before_path=output/"loaded-text-before.bin";before_path.write_bytes(loaded)
    report["loaded_before"]=identity(before_path)
    journal_path=output/"observations.jsonl"
    try:
        with journal_path.open("x") as journal:
            for index,case in enumerate(oracle.cases()):
                roots=[Allocation(raw,index*3+position) for position,raw in enumerate(case["roots"])]
                observation=observe(functions,case["entry"],roots,case["declared"],case["label"],journal)
                report["ordinary"].append(observation);report["actual_native_calls"]+=1
                verify_observation(observation,case["entry"],case["label"],case["roots"],case["declared"])
            for history_index,plan in enumerate(oracle.histories()):
                allocations={name:Allocation(raw,10000+history_index*100+index)
                             for index,(name,raw) in enumerate(plan["initial"].items())}
                group=dict(name=plan["name"],observations=[],allocations={
                    key:dict(address=root.address,seed=root.seed,payload_size=root.size,
                             initial_envelope=root.envelope().hex())
                    for key,root in allocations.items()})
                report["histories"].append(group)
                for label,name,used,updates in plan["steps"]:
                    for key,raw in updates.items():
                        assert key in READ_INPUTS,"Retain actual CPU and accounting workspace allocations"
                        allocations[key].replace(raw)
                    expected_before=[allocations[key].payload() for key in used]
                    observation=observe(functions,name,[allocations[key] for key in used],oracle.SIZES[name],label,journal)
                    report["actual_native_calls"]+=1
                    group["observations"].append(dict(observation=observation,root_names=list(used),
                        explicit_input_updates={key:value.hex() for key,value in updates.items()}))
                    verify_observation(observation,name,label,expected_before,oracle.SIZES[name])
                group["final_roots"]={}
                for key,raw in plan["final_roots"].items():
                    assert allocations[key].payload()==raw
                    group["final_roots"][key]=raw.hex()
            after=ctypes.string_at(*text_region);assert after==loaded
            after_path=output/"loaded-text-after.bin";after_path.write_bytes(after)
            report["loaded_after"]=identity(after_path)
            assert identity(library_path)==report["library"]
            report["production_native_calls"]=report["actual_native_calls"]
            for index,case in enumerate(oracle.controls()):
                control_dir=output/("controlled-"+case["name"]);control_dir.mkdir()
                controlled=build.build_control(control_dir/"build",built,case["name"])
                row=dict(name=case["name"],control_role=case["control_role"],forced_success_status=case["forced_success_status"],
                         build_report=identity(control_dir/"build/report.json"),library=controlled["shared_library"],
                         status="FAIL")
                report["controls"].append(row)
                control_library,control_functions,region,before=load_library(controlled["shared_library"]["path"])
                libraries.append(control_library)
                before_path=control_dir/"loaded-text-before.bin";before_path.write_bytes(before)
                row["loaded_before"]=identity(before_path)
                roots=[Allocation(raw,20000+index*3+position) for position,raw in enumerate(case["roots"])]
                observed=observe(control_functions,"publish",roots,case["declared"],case["name"],journal)
                row["observation"]=observed;report["actual_native_calls"]+=1
                verify_observation(observed,"publish",case["name"],case["roots"],case["declared"],
                    control_role=case["control_role"],forced_success_status=case["forced_success_status"])
                after=ctypes.string_at(*region);assert after==before
                after_path=control_dir/"loaded-text-after.bin";after_path.write_bytes(after)
                row["loaded_after"]=identity(after_path)
                assert identity(controlled["shared_library"]["path"])==row["library"]
                row.update(status="CONTROL_PASS",actual_native_calls=1,complete_selected_provider_body_retained=True)
        report["journal"]=identity(journal_path)
        report.update(status="PASS",ordinary_calls=len(report["ordinary"]),
                      retained_calls=sum(len(group["observations"]) for group in report["histories"]),
                      history_count=len(report["histories"]),controlled_native_calls=len(report["controls"]),
                      persistent_CPU_and_workspace_reused=True,loaded_complete_text_unchanged=True,
                      guard_bytes_per_side=GUARD,
                      actual_bridge_calls=len(report["ordinary"])+len(report["controls"])+sum(
                          item["observation"]["entry"]=="publish" for group in report["histories"] for item in group["observations"]),
                      original_provider_support_calls=sum(item["observation"]["entry"]!="publish"
                          for group in report["histories"] for item in group["observations"]))
        verify(report)
    except BaseException as error:
        report.update(status="FAIL",error=repr(error))
        if journal_path.exists():report["journal"]=identity(journal_path)
        build.write_json(output/"report.json",report)
        raise
    build.write_json(output/"report.json",report)
    return report

def observations(report):
    """Replay captured bytes only; no native target is called here."""
    cases=oracle.cases();assert len(report["ordinary"])==len(cases)
    flattened=[]
    for index,(row,case) in enumerate(zip(report["ordinary"],cases,strict=True)):
        assert row["seeds"]==[index*3+position for position in range(3)]
        verify_observation(row,case["entry"],case["label"],case["roots"],case["declared"])
        flattened.append(row)
    plans=oracle.histories();assert len(report["histories"])==len(plans)
    for history_index,(group,plan) in enumerate(zip(report["histories"],plans,strict=True)):
        assert group["name"]==plan["name"]
        retained=dict(plan["initial"])
        seeds={name:10000+history_index*100+index for index,name in enumerate(retained)}
        addresses={}
        assert set(group["allocations"])==set(retained)
        all_spans=[]
        for key,raw in retained.items():
            record=group["allocations"][key]
            assert record["seed"]==seeds[key] and record["payload_size"]==len(raw)
            address=record["address"];assert type(address)is int and 0<address<(1<<64)
            assert bytes.fromhex(record["initial_envelope"])==guard_bytes(seeds[key],0)+raw+guard_bytes(seeds[key],1)
            all_spans.append((address-GUARD,address+len(raw)+GUARD))
        all_spans.sort()
        assert all(left[1]<=right[0] for left,right in zip(all_spans,all_spans[1:]))
        assert len(group["observations"])==len(plan["steps"])
        for saved,(label,name,used,updates) in zip(group["observations"],plan["steps"],strict=True):
            assert saved["root_names"]==list(used)
            assert saved["explicit_input_updates"]=={key:value.hex() for key,value in updates.items()}
            for key,raw in updates.items():
                assert key in READ_INPUTS
                retained[key]=raw
            row=saved["observation"]
            assert row["seeds"]==[seeds[key] for key in used]
            for key,address in zip(used,row["addresses"],strict=True):
                assert address==group["allocations"][key]["address"]
                assert key not in addresses or addresses[key]==address
                addresses[key]=address
            after=verify_observation(row,name,label,[retained[key] for key in used],oracle.SIZES[name])
            for key,raw in zip(used,after,strict=True):retained[key]=raw
            flattened.append(row)
        assert set(group["final_roots"])==set(plan["final_roots"])=={"cpu","workspace"}
        for key,raw in plan["final_roots"].items():assert retained[key]==raw==bytes.fromhex(group["final_roots"][key])
    controls=oracle.controls();assert len(report["controls"])==len(controls)
    for index,(row,case) in enumerate(zip(report["controls"],controls,strict=True)):
        assert row["name"]==case["name"] and row["status"]=="CONTROL_PASS"
        assert row["control_role"]==case["control_role"] and row["forced_success_status"]==case["forced_success_status"]
        assert row["actual_native_calls"]==1 and row["complete_selected_provider_body_retained"] is True
        observed=row["observation"]
        assert observed["seeds"]==[20000+index*3+position for position in range(3)]
        verify_observation(observed,"publish",case["name"],case["roots"],case["declared"],
                           control_role=case["control_role"],forced_success_status=case["forced_success_status"])
        flattened.append(observed)
    counts=(len(cases),sum(len(plan["steps"]) for plan in plans),len(plans),len(controls))
    assert (report["ordinary_calls"],report["retained_calls"],report["history_count"],report["controlled_native_calls"])==counts
    assert report["production_native_calls"]==sum(counts[:2])
    assert report["actual_native_calls"]==sum(counts[:2])+counts[3]
    assert report["persistent_CPU_and_workspace_reused"] is report["loaded_complete_text_unchanged"] is True
    assert report["guard_bytes_per_side"]==GUARD==64
    retained_bridge=sum(step[1]=="publish" for plan in plans for step in plan["steps"])
    assert report["actual_bridge_calls"]==len(cases)+retained_bridge+len(controls)
    assert report["original_provider_support_calls"]==counts[1]-retained_bridge
    for key,value in scope().items():assert report[key]==value
    return flattened,counts

def verify(report):
    assert report["schema"]==SCHEMA and report["status"]=="PASS"
    output=Path(report["output"]);assert output==output.resolve()
    build_path=output/"build/report.json";assert report["build_report"]==identity(build_path)
    built=build.verify(json.loads(build_path.read_bytes()))
    assert report["library"]==built["shared_library"]==identity(built["shared_library"]["path"])
    def loaded(row,directory):
        expected=build.elf(Path(row["library"]["path"]).read_bytes())["sections"][".text"]["data"]
        for key,name in (("loaded_before","loaded-text-before.bin"),("loaded_after","loaded-text-after.bin")):
            path=directory/name
            assert row[key]==identity(path) and path.read_bytes()==expected
    loaded(report,output)
    for row in report["controls"]:
        directory=output/("controlled-"+row["name"])
        path=directory/"build/report.json"
        assert row["build_report"]==identity(path)
        controlled=build.verify_control(json.loads(path.read_bytes()),built)
        assert row["library"]==controlled["shared_library"]==identity(controlled["shared_library"]["path"])
        assert controlled["control"]["role"]==row["control_role"] and controlled["control"]["forced_success_status"]==row["forced_success_status"]
        loaded(row,directory)
    flattened,counts=observations(report)
    journal=output/"observations.jsonl";assert report["journal"]==identity(journal)
    assert [json.loads(line) for line in journal.read_text().splitlines()]==flattened
    return dict(status="PASS",recorded_actual_native_calls=sum(counts[:2])+counts[3],
                production_native_calls=sum(counts[:2]),ordinary_calls=counts[0],retained_calls=counts[1],
                actual_bridge_calls=report["actual_bridge_calls"],
                original_provider_support_calls=report["original_provider_support_calls"],
                histories=counts[2],controlled_provider_native_calls=counts[3],
                sources=len(built["source_inputs"]),production_objects=3,production_ABI_records=9,
                production_exports=7,production_external_relocations=2,
                maximum_required_stack_bytes=built["stack"]["required_stack_bytes"],**scope())

def flip_hex(value,at):
    raw=bytearray.fromhex(value)
    raw[at]^=1
    return raw.hex()


def saved_checks(report,report_path):
    """Saved-record consistency checks; no target loading or memory-fault experiment."""
    original=identity(report_path);result=verify(report);variants=[];checks=[]
    bad=copy.deepcopy(report);bad["ordinary"][0]["observed_status"]+=1<<32
    variants.append(("full-u64-result",bad))
    bad=copy.deepcopy(report);row=bad["ordinary"][0]
    row["after_envelopes"][1]=flip_hex(row["after_envelopes"][1],GUARD+56)
    variants.append(("readonly-cpu-owner",bad))
    bad=copy.deepcopy(report);row=bad["ordinary"][0]
    row["after_envelopes"][2]=flip_hex(row["after_envelopes"][2],GUARD+96)
    variants.append(("non-cpu-own-field-preservation",bad))
    bad=copy.deepcopy(report);row=bad["ordinary"][0]
    row["after_envelopes"][2]=flip_hex(row["after_envelopes"][2],GUARD+168)
    variants.append(("complete-children-preservation",bad))
    bad=copy.deepcopy(report);row=bad["ordinary"][0]
    row["after_envelopes"][2]=flip_hex(row["after_envelopes"][2],GUARD+256)
    variants.append(("self-thread-complete-equality",bad))
    bad=copy.deepcopy(report)
    row=next(item["observation"] for item in bad["histories"][0]["observations"]
             if item["observation"]["label"]=="stale-accounting-keeps-public-owner")
    row["after_envelopes"][2]=flip_hex(row["after_envelopes"][2],GUARD+32)
    variants.append(("refusal-preserves-public-owner",bad))
    bad=copy.deepcopy(report)
    row=next(item["observation"] for item in bad["controls"] if item["name"]=="accounting-high-zero")
    row["after_envelopes"][2]=flip_hex(row["after_envelopes"][2],GUARD+680)
    variants.append(("controlled-private-owner-after-real-stores",bad))
    bad=copy.deepcopy(report);row=bad["ordinary"][0]
    row["after_envelopes"][2]=flip_hex(row["after_envelopes"][2],0)
    variants.append(("allocation-guard",bad))
    bad=copy.deepcopy(report);bad["histories"][0]["allocations"]["cpu"]["address"]+=4096
    variants.append(("retained-cpu-allocation",bad))
    bad=copy.deepcopy(report);bad["histories"][0]["observations"].pop(0)
    variants.append(("missing-native-initialization-step",bad))
    bad=copy.deepcopy(report);bad["controls"][0]["forced_success_status"]=0
    variants.append(("controlled-full-u64-provider-status",bad))
    bad=copy.deepcopy(report);bad["real_process_cpu_time"]=True
    variants.append(("unsupported-real-time-claim",bad))
    for name,altered in variants:
        try:observations(altered)
        except (AssertionError,ValueError,TypeError,KeyError) as error:
            checks.append(dict(name=name,rejected=True,error_type=type(error).__name__))
        else:raise AssertionError(("saved observer accepted altered records",name))
    assert identity(report_path)==original
    return dict(schema="heptakernel.task-cpu-accounting-publish-saved-checks.v1",status="PASS",
                source_report=original,strict_complete_build_replay=result,checks=checks,rejected=len(checks),
                new_native_calls=0,target_library_loads=0,hardware_clock_connected=False,
                real_process_cpu_time=False,
                scope="Saved-record checks only; no new native execution or memory-fault experiments")

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--core-compiler",type=Path)
    parser.add_argument("--disjoint-compiler-dir",type=Path)
    parser.add_argument("--output",type=Path)
    parser.add_argument("--verify-only",type=Path)
    parser.add_argument("--saved-checks",type=Path)
    args=parser.parse_args()
    if args.verify_only or args.saved_checks:
        assert not (args.verify_only and args.saved_checks)
        assert args.core_compiler is None and args.disjoint_compiler_dir is None
        path=args.verify_only or args.saved_checks
        before=identity(path);raw=path.read_bytes();report=json.loads(raw)
        # The saved reader is forbidden from loading a target shared library.
        def forbidden(*_args,**_kwargs):
            raise AssertionError("saved reader attempted native execution")
        ctypes.CDLL=forbidden
        if args.saved_checks:
            assert args.output
            args.output.mkdir(parents=True,exist_ok=False)
            result=saved_checks(report,path)
            build.write_json(args.output/"report.json",result)
        else:
            assert args.output is None
            result=verify(report)
        assert identity(path)==before and path.read_bytes()==raw
    else:
        assert args.output and args.core_compiler and args.disjoint_compiler_dir
        report=native(args.output,args.core_compiler,args.disjoint_compiler_dir)
        result=verify(report)
    print(json.dumps(result,sort_keys=True))

if __name__=="__main__":
    main()
