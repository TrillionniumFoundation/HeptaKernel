#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute and independently replay supplied-clock numeric HPET epoch conversions."""
from __future__ import annotations
import argparse
import copy
import ctypes
import json
import os
from pathlib import Path
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit("HPET epoch conversion qualification requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import hpet_epoch_ns_values_v1_build_support as build
import hpet_epoch_ns_values_v1_oracle as oracle

SCHEMA = "heptakernel.hpet-epoch-ns-values-host.v1"
GUARD = 64
EXPORTS = dict(zip(oracle.NAMES, build.EXPORTS, strict=True))
PARAMETERS = {row["name"]: row["parameters"] for row in json.loads(build.ABI.read_bytes())["exports"]}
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
    base = ctypes.cast(functions["convert"], ctypes.c_void_p).value - parsed["symbols"][first]["value"]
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


def verify_observation(row, name, label, expected_before, declared):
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
    expected_status, expected_roots = oracle.predict(name, actual_before, declared)
    assert type(row["observed_status"]) is int and 0 <= row["observed_status"] < (1 << 64)
    assert row["observed_status"] == expected_status
    assert tuple(actual_after) == expected_roots
    return tuple(actual_after)



def scope():
    return dict(guest_executions=0,actual_current_authority_authenticated=False,
                hardware_clock_connected=False,clock_incarnation_issued=False,stateless_numeric_conversion=True,
                real_process_cpu_time=False,default_runtime_integrated=False,syscall_complete=False,
                full_linux_acceptance="HOLD")


def native(output, core_compiler, disjoint_compiler_dir):
    output=Path(output).resolve()
    output.mkdir(exist_ok=False)
    built=build.build(output/"build",core_compiler=core_compiler,
                      disjoint_compiler_dir=disjoint_compiler_dir)
    report=dict(schema=SCHEMA,status="FAIL",output=str(output),
                build_report=identity(output/"build/report.json"),ordinary=[],histories=[],
                actual_native_calls=0,**scope())
    library_path=Path(built["shared_library"]["path"])
    report["library"]=identity(library_path)
    library,functions,text_region,loaded=load_library(library_path)
    before_path=output/"loaded-text-before.bin"
    before_path.write_bytes(loaded)
    report["loaded_before"]=identity(before_path)
    journal_path=output/"observations.jsonl"
    try:
        with journal_path.open("x") as journal:
            for index,case in enumerate(oracle.cases()):
                roots=[Allocation(raw,index*3+position) for position,raw in enumerate(case["roots"])]
                observation=observe(functions,case["entry"],roots,case["declared"],case["label"],journal)
                report["ordinary"].append(observation)
                report["actual_native_calls"]+=1
                verify_observation(observation,case["entry"],case["label"],case["roots"],case["declared"])
            for history_index,plan in enumerate(oracle.histories()):
                initial=plan["initial"]
                allocations={name:Allocation(raw,10000+history_index*100+index)
                             for index,(name,raw) in enumerate(initial.items())}
                group=dict(name=plan["name"],observations=[])
                report["histories"].append(group)
                for label,name,used,updates in plan["steps"]:
                    for root_name,raw in updates.items():
                        assert root_name=="request","History retains the actual output and only updates its read-only request"
                        allocations[root_name].replace(raw)
                    expected_before=[allocations[key].payload() for key in used]
                    observation=observe(functions,name,[allocations[key] for key in used],
                                        oracle.SIZES[name],label,journal)
                    report["actual_native_calls"]+=1
                    group["observations"].append(dict(observation=observation,root_names=list(used),
                        explicit_input_updates={key:value.hex() for key,value in updates.items()}))
                    verify_observation(observation,name,label,expected_before,oracle.SIZES[name])
                assert allocations["output"].payload()==plan["final_output"]
                group["final_output"]=allocations["output"].payload().hex()
        after=ctypes.string_at(*text_region)
        assert after==loaded
        after_path=output/"loaded-text-after.bin"
        after_path.write_bytes(after)
        report["loaded_after"]=identity(after_path)
        assert identity(library_path)==report["library"]
        report["journal"]=identity(journal_path)
        report.update(status="PASS",ordinary_calls=len(report["ordinary"]),
                      retained_calls=sum(len(group["observations"]) for group in report["histories"]),
                      history_count=len(report["histories"]),persistent_outputs_reused=True,
                      loaded_complete_text_unchanged=True,guard_bytes_per_side=GUARD)
        verify(report)
    except BaseException as error:
        report.update(status="FAIL",error=repr(error))
        if journal_path.exists():
            report["journal"]=identity(journal_path)
        build.write_json(output/"report.json",report)
        raise
    build.write_json(output/"report.json",report)
    return report


def observations(report):
    """Replay recorded native bytes; this function performs no target calls."""
    cases=oracle.cases()
    assert len(report["ordinary"])==len(cases)
    flattened=[]
    for index,(row,case) in enumerate(zip(report["ordinary"],cases,strict=True)):
        assert row["seeds"]==[index*3+position for position in range(len(case["roots"]))]
        verify_observation(row,case["entry"],case["label"],case["roots"],case["declared"])
        flattened.append(row)
    plans=oracle.histories()
    assert len(report["histories"])==len(plans)
    for history_index,(group,plan) in enumerate(zip(report["histories"],plans,strict=True)):
        assert group["name"]==plan["name"]
        retained=dict(plan["initial"])
        seeds={name:10000+history_index*100+index for index,name in enumerate(retained)}
        addresses={}
        assert len(group["observations"])==len(plan["steps"])
        for saved,(label,name,used,updates) in zip(group["observations"],plan["steps"],strict=True):
            assert saved["root_names"]==list(used)
            assert saved["explicit_input_updates"]=={key:value.hex() for key,value in updates.items()}
            for key,raw in updates.items():
                assert key=="request"
                retained[key]=raw
            row=saved["observation"]
            assert row["seeds"]==[seeds[key] for key in used]
            for key,address in zip(used,row["addresses"],strict=True):
                assert key not in addresses or addresses[key]==address
                addresses[key]=address
            after=verify_observation(row,name,label,[retained[key] for key in used],oracle.SIZES[name])
            for key,raw in zip(used,after,strict=True):
                retained[key]=raw
            flattened.append(row)
        assert retained["output"]==plan["final_output"]==bytes.fromhex(group["final_output"])
    counts=(len(cases),sum(len(plan["steps"]) for plan in plans),len(plans))
    assert (report["ordinary_calls"],report["retained_calls"],report["history_count"])==counts
    assert report["actual_native_calls"]==sum(counts[:2])
    assert report["persistent_outputs_reused"] is report["loaded_complete_text_unchanged"] is True
    assert report["guard_bytes_per_side"]==GUARD==64
    for key,value in scope().items():
        assert report[key]==value
    return flattened,counts


def verify(report):
    assert report["schema"]==SCHEMA and report["status"]=="PASS"
    output=Path(report["output"])
    assert output==output.resolve()
    build_path=output/"build/report.json"
    assert report["build_report"]==identity(build_path)
    built=build.verify(json.loads(build_path.read_bytes()))
    assert report["library"]==built["shared_library"]==identity(built["shared_library"]["path"])
    expected_text=build.elf(Path(report["library"]["path"]).read_bytes())["sections"][".text"]["data"]
    for key,name in (("loaded_before","loaded-text-before.bin"),("loaded_after","loaded-text-after.bin")):
        path=output/name
        assert report[key]==identity(path) and path.read_bytes()==expected_text
    flattened,counts=observations(report)
    journal=output/"observations.jsonl"
    assert report["journal"]==identity(journal)
    assert [json.loads(line) for line in journal.read_text().splitlines()]==flattened
    return dict(status="PASS",recorded_actual_native_calls=sum(counts[:2]),
                ordinary_calls=counts[0],retained_calls=counts[1],histories=counts[2],
                sources=len(built["source_inputs"]),objects=1,ABI_records=1,exports=1,
                maximum_required_stack_bytes=built["stack"]["required_stack_bytes"],
                **scope())


def flip_hex(value,at):
    raw=bytearray.fromhex(value)
    raw[at]^=1
    return raw.hex()


def saved_checks(report,report_path):
    """Saved-data rejection checks only; no new compiled code or native execution."""
    original=identity(report_path)
    result=verify(report)
    checks=[]
    variants=[]
    bad=copy.deepcopy(report);bad["ordinary"][0]["observed_status"]+=1<<32
    variants.append(("full-u64-status",bad))
    bad=copy.deepcopy(report);row=bad["ordinary"][0]
    row["after_envelopes"][1]=flip_hex(row["after_envelopes"][1],GUARD+16)
    variants.append(("mutable-payload",bad))
    bad=copy.deepcopy(report);row=bad["ordinary"][0]
    row["after_envelopes"][0]=flip_hex(row["after_envelopes"][0],GUARD)
    variants.append(("readonly-request",bad))
    bad=copy.deepcopy(report);row=bad["ordinary"][0]
    row["after_envelopes"][1]=flip_hex(row["after_envelopes"][1],0)
    variants.append(("left-guard",bad))
    bad=copy.deepcopy(report)
    bad["histories"][0]["observations"][2]["observation"]["addresses"][1]+=4096
    variants.append(("retained-allocation",bad))
    bad=copy.deepcopy(report);bad["histories"][0]["observations"].pop()
    variants.append(("missing-history-step",bad))
    bad=copy.deepcopy(report);bad["ordinary"].pop()
    variants.append(("missing-ordinary-case",bad))
    bad=copy.deepcopy(report);bad["hardware_clock_connected"]=True
    variants.append(("unsupported-measurement-claim",bad))
    for name,altered in variants:
        try:
            observations(altered)
        except (AssertionError,ValueError,TypeError,KeyError) as error:
            checks.append(dict(name=name,rejected=True,error_type=type(error).__name__))
        else:
            raise AssertionError(("Saved observer accepted altered data",name))
    assert identity(report_path)==original
    return dict(schema="heptakernel.hpet-epoch-ns-values-saved-checks.v1",status="PASS",
                source_report=original,strict_complete_build_replay=result,
                checks=checks,rejected=len(checks),new_native_calls=0,
                target_library_loads=0,hardware_clock_connected=False,real_process_cpu_time=False,
                scope="Pure saved-data consistency checks, without native execution or memory-fault tests")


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
