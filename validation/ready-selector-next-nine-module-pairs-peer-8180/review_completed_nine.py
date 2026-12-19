#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Read nine completed original compiler pairs as bytes; never invoke a producer or object.

The strict ELF data parser and bounded-read primitives are copied verbatim from
8863825808cb6cb76d5f7da4bc825f4ebb6cd7fc, a prior data-only review.
No original review program is imported or executed.
"""
from pathlib import Path
import hashlib
import json
import os
import stat
import struct
import sys

MAX_FILE = 1 << 20
CACHE = {}
INPUT_ROWS = {}
SOURCE_COMMIT = "2079ec1e15bcb634c6c3a569e22a577464dacace"
DRIVER_PIN = {"bytes":13766,"sha256":"809b04b606f327ac9254403ccd18ad4eeafd672fb94b5003184bef8cc0df403b","git_blob":"95b3c3efb37ada6849afcfa6caca84e9172f755f"}
PINS = {
  "plan": {
    "bytes": 5911,
    "sha256": "225910c6b4cd59d901df7a7c0ec501b328bc99e7ee6574d655fa7c6a7bb379c9",
    "git_blob": "e9fcd0e3505d9695e77fcb419fa55caf3f564cad"
  },
  "manifest": {
    "bytes": 11264,
    "sha256": "57b9fccaae9eeeb7733ac51b808c5ffe73f6fb99889bc42a26aadc35529f11a7",
    "git_blob": "6f465bd24303b1810e411f3917b417cd0e8539a8"
  },
  "observer": {
    "bytes": 16211,
    "sha256": "209ae05aecf376430ef49b8224c553df314cccf0e5415381f06f525cfd867fd9",
    "git_blob": "1d7643b0031e3201acf72a01cdaa7f955f489da5"
  },
  "compiler": {
    "bytes": 844026,
    "sha256": "970a16f48687678c0df1b307a987ef9651d81481c70563af1cf4c92c536a70f4",
    "git_blob": "a7b833c667f7c2ccfc7a7a5f603df5d2144bdf62"
  }
}

def require(ok,message):
    if not ok:raise ValueError(message)
def identity(raw):
    return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),
      "git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode("ascii")+b"\0"+raw).hexdigest()}
def whole_identity(row):
    return {k:row[k] for k in ("bytes","sha256","git_blob")}
def read_regular(path):
    path=Path(path)
    require(path.is_absolute(),"absolute input path")
    cursor=Path(path.anchor)
    for part in path.parts[1:]:
        cursor/=part
        st=cursor.lstat()
        require(not stat.S_ISLNK(st.st_mode),"input symlink")
        if cursor!=path:require(stat.S_ISDIR(st.st_mode),"input ancestor directory")
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        a=os.fstat(fd)
        require(stat.S_ISREG(a.st_mode) and 0<=a.st_size<=MAX_FILE,"regular bounded complete input")
        chunks=[];left=a.st_size+1
        while left:
            piece=os.read(fd,min(left,65536))
            if not piece:break
            chunks.append(piece);left-=len(piece)
        raw=b"".join(chunks);b=os.fstat(fd);c=path.lstat()
        fields=("st_dev","st_ino","st_size","st_mtime_ns","st_ctime_ns","st_mode")
        require(len(raw)==a.st_size and all(getattr(a,k)==getattr(b,k)==getattr(c,k) for k in fields),"whole stable file")
        return raw,stat.S_IMODE(a.st_mode)
    finally:os.close(fd)
def read(path,pin=None):
    path=str(Path(path))
    raw,mode=read_regular(path)
    if pin is not None:require(identity(raw)==whole_identity(pin),"whole fixed identity: "+path)
    if path in CACHE:require(CACHE[path]==raw,"whole repeated input equality: "+path)
    else:CACHE[path]=raw;INPUT_ROWS[path]={"path":path,"mode":format(mode,"04o"),**identity(raw)}
    return raw
def unique(pairs):
    o={}
    for k,v in pairs:
        require(k not in o,"duplicate JSON key");o[k]=v
    return o
def nonfinite(value):
    raise ValueError("nonfinite JSON "+value)
def parse_json(raw):
    return json.loads(raw.decode("ascii"),object_pairs_hook=unique,parse_constant=nonfinite)
def extent(raw,offset,size):
    require(type(offset) is int and type(size) is int and 0<=offset<=len(raw) and 0<=size<=len(raw)-offset,"bounded data interval")
    return raw[offset:offset+size]
def align8(n):return (n+7)&~7

def inspect_fixed_object(raw,expected_exports):
    require(64+7*64<=len(raw)<=MAX_FILE,"bounded ELF object")
    ident=b"\x7fELF\x02\x01\x01"+b"\0"*9
    eh=struct.unpack_from("<16sHHIQQQIHHHHHH",raw)
    require(eh[0]==ident and eh[1:6]==(1,62,1,0,0),"ELF identity/ET_REL/x86_64/no entry or PHDR")
    shoff=eh[6]
    require(eh[7:]==(0,64,0,0,64,7,4),"exact ELF header tail")
    require(shoff+7*64==len(raw),"full terminal section table")
    sections=[struct.unpack_from("<IIQQQQIIQQ",raw,shoff+64*i) for i in range(7)]
    ntext=sections[1][5]
    require(0<ntext<=MAX_FILE-64,"complete positive text")
    text=extent(raw,64,ntext)
    strtab=b"\0"+b"".join(n.encode("ascii")+b"\0" for n in expected_exports)
    shstrings=b"\0.text\0.symtab\0.strtab\0.shstrtab\0.note.GNU-stack\0.rela.text\0"
    symoff=align8(64+ntext);symlen=(2+len(expected_exports))*24
    stroff=symoff+symlen;shstroff=stroff+len(strtab)
    noteoff=shstroff+len(shstrings);relaoff=align8(noteoff)
    names=["",".text",".symtab",".strtab",".shstrtab",".note.GNU-stack",".rela.text"]
    nameoff={n:(0 if not n else shstrings.index(n.encode()+b"\0")) for n in names}
    expected_rows=[
      (0,0,0,0,0,0,0,0,0,0),
      (nameoff[".text"],1,6,0,64,ntext,0,0,16,0),
      (nameoff[".symtab"],2,0,0,symoff,symlen,3,2,8,24),
      (nameoff[".strtab"],3,0,0,stroff,len(strtab),0,0,1,0),
      (nameoff[".shstrtab"],3,0,0,shstroff,len(shstrings),0,0,1,0),
      (nameoff[".note.GNU-stack"],1,0,0,noteoff,0,0,0,1,0),
      (nameoff[".rela.text"],4,0,0,relaoff,0,2,1,8,24)]
    require(sections==expected_rows and shoff==relaoff,"all seven complete section descriptors/layout")
    require(extent(raw,stroff,len(strtab))==strtab and extent(raw,shstroff,len(shstrings))==shstrings,"complete symbol/section strings")
    symraw=extent(raw,symoff,symlen)
    symbols=[struct.unpack_from("<IBBHQQ",symraw,24*i) for i in range(2+len(expected_exports))]
    require(symbols[:2]==[(0,0,0,0,0,0),(0,3,0,1,0,0)],"null and local text-section symbols")
    exports=[];symbol_rows=[];reconstructed_symbols=symraw[:48]
    for name,sym in zip(expected_exports,symbols[2:]):
        no,info,other,section,value,size=sym
        expected_name=strtab.index(name.encode()+b"\0")
        require((no,info,other,section)==(expected_name,0x12,0,1),"exact global function symbol; no undefined/weak/extra symbols")
        require(0<size<=ntext and value<=ntext-size,"whole export range in text")
        exports.append({"name":name,"offset":value,"bytes":size})
        symbol_rows.append({"name":name,"name_offset":no,"info":info,"other":other,"section_index":section,"value":value,"size":size})
        reconstructed_symbols+=struct.pack("<IBBHQQ",expected_name,0x12,0,1,value,size)
    spans=sorted((x["offset"],x["offset"]+x["bytes"]) for x in exports)
    require(all(a[1]<=b[0] for a,b in zip(spans,spans[1:])),"disjoint exact global export spans")
    expected_header=(ident,1,62,1,0,0,relaoff,0,64,0,0,64,7,4)
    rebuilt=struct.pack("<16sHHIQQQIHHHHHH",*expected_header)+text
    rebuilt+=b"\0"*(symoff-len(rebuilt))+reconstructed_symbols+strtab+shstrings
    rebuilt+=b"\0"*(relaoff-len(rebuilt))
    rebuilt+=b"".join(struct.pack("<IIQQQQIIQQ",*r) for r in expected_rows)
    require(rebuilt==raw,"entire ELF reconstructed: all nontext bytes and padding accounted")
    described=[]
    for index,(name,row) in enumerate(zip(names,expected_rows)):
        described.append({"index":index,"name":name,"type":row[1],"flags":row[2],
          "offset":row[4],"bytes":row[5],"alignment":row[8],"entry_bytes":row[9],
          "identity":identity(extent(raw,row[4],row[5]))})
    projection={"kind":"ELF64_X86_64_RELOCATABLE_KERNEL_COMPONENT_DATA",
      "sections":described,"text":identity(text),"exports":exports,
      "undefined_symbols":[],"relocation_records":0,
      "object_loaded_or_entered":False,"source_to_machine_semantic_proof":False}
    return {"object":identity(raw),"text":identity(text),"exports":exports,
      "section_count":7,"symbol_count":len(symbols),"symbols":symbol_rows,
      "whole_section_headers":[list(x) for x in expected_rows],
      "all_nontext_bytes_accounted_for":True,"zero_padding_bytes":symoff-64-ntext+relaoff-noteoff,
      "non_executable_stack_marker":True,"stack_runtime_permissions_observed":False,
      "program_headers":0,"undefined_symbols":0,"relocation_records":0,
      "private_helpers_exported":False,"report_projection":projection}

def review_pair(module, spec_path, directory, stdout_path, stderr_path, plan, authored):
    name = module["name"]
    source_key = "src/x86_native_" + name + ".hepta"
    require(module["expected_exports"] == ["f0"] and source_key in authored,
            "one exact public export and authored module")
    expected_files = {"observer.py", "spec.json", "compiler", "input.hepta", "report.json",
                      "output-1", "stderr-1", "output-2", "stderr-2"}
    require(directory.is_dir() and not directory.is_symlink()
            and {p.name for p in directory.iterdir()} == expected_files,
            "complete successful original pair directory without failure markers")
    spec_raw = read(spec_path)
    spec = parse_json(spec_raw)
    expected_spec = {"schema": "heptakernel.ready-selector-kernel-module-pair.v1",
                     "kind": "kernel_object", "compiler": plan["compiler"],
                     "source": module["source"], "expected_exports": ["f0"]}
    require(spec == expected_spec, "complete original spec equals fixed plan")
    source = read(module["source"]["path"], authored[source_key])
    require(source.splitlines()[:2] ==
            [b"hia-asm.v1 hepta.hia.program.kernel-tlb.v1 selfhost_elf", b"exports(f0)"],
            "complete source header and public declaration")
    compiler = read(plan["compiler"]["path"], PINS["compiler"])
    observer = read(plan["observer"]["path"], PINS["observer"])
    require(read(directory / "compiler") == compiler
            and read(directory / "input.hepta") == source
            and read(directory / "observer.py") == observer
            and read(directory / "spec.json") == spec_raw,
            "complete preserved input copies equal fixed original bytes")
    report_raw = read(directory / "report.json")
    report = parse_json(report_raw)
    outputs = [read(directory / ("output-" + str(i))) for i in (1, 2)]
    errors = [read(directory / ("stderr-" + str(i))) for i in (1, 2)]
    outer_stdout = read(stdout_path)
    outer_stderr = read(stderr_path)
    require(outputs[0] == outputs[1] and errors == [b"", b""] and outer_stderr == b"",
            "both whole outputs and all complete stderr streams")
    expected_keys = {"schema", "status", "kind", "spec", "spec_identity", "observer",
                     "commands", "planned_compiler_calls", "wall_seconds_per_call",
                     "cpu_seconds_per_call", "maximum_output_bytes", "kernel_object_executions",
                     "old_workflows_invoked", "native_units", "guest_boots",
                     "successful_original_outer_terminal_required", "actual_compiler_calls",
                     "identical_outputs", "output", "ELF", "complete_inputs_outputs_postchecked",
                     "first_failure"}
    require(set(report) == expected_keys, "complete original observer success report fields")
    require(report["schema"] == "heptakernel.ready-selector-kernel-module-pair-result.v1"
            and report["status"] == "PASS_COMPILATION_PAIR_AND_ELF_DATA_REVIEW"
            and report["kind"] == "kernel_object", "original report success scope")
    require(report["spec"] == expected_spec and report["spec_identity"] == identity(spec_raw)
            and report["observer"] == PINS["observer"], "whole source/spec/observer provenance")
    for key, expected in (("planned_compiler_calls", 2), ("actual_compiler_calls", 2),
                          ("wall_seconds_per_call", 90), ("cpu_seconds_per_call", 60),
                          ("maximum_output_bytes", MAX_FILE), ("kernel_object_executions", 0),
                          ("old_workflows_invoked", 0), ("native_units", 0), ("guest_boots", 0)):
        require(type(report[key]) is int and report[key] == expected, "original integer field " + key)
    require(report["first_failure"] is None and report["identical_outputs"] is True
            and report["complete_inputs_outputs_postchecked"] is True
            and report["successful_original_outer_terminal_required"] is True,
            "original report postread and terminal requirements")
    require(type(report["commands"]) is list and len(report["commands"]) == 2,
            "exact original two compiler receipt rows")
    for ordinal, row in enumerate(report["commands"], 1):
        expected = {"argv": [str(directory / "compiler")], "attempted": True,
                    "cwd": str(directory), "environment": {"PATH": ""}, "ordinal": ordinal,
                    "returncode": 0, "stdin": identity(source),
                    "stdout": identity(outputs[ordinal - 1]), "stderr": identity(b"")}
        require(row == expected and type(row["returncode"]) is int
                and type(row["ordinal"]) is int and row["attempted"] is True,
                "entire original command and complete stream identities")
    elf = inspect_fixed_object(outputs[0], ["f0"])
    require(json.dumps(report["ELF"], sort_keys=True, separators=(",", ":")) ==
            json.dumps(elf["report_projection"], sort_keys=True, separators=(",", ":"))
            and report["output"] == identity(outputs[0]),
            "independent typed complete ELF reconstruction equals original observer projection")
    require(report_raw == (json.dumps(report, sort_keys=True, indent=2) + "\n").encode("ascii"),
            "entire original observer report uses its frozen canonical serialization")
    expected_stdout = (json.dumps({"compiler_calls": 2, "kernel_object_executions": 0,
                       "kind": "kernel_object", "output": identity(outputs[0]),
                       "status": "PASS_COMPILATION_PAIR_AND_ELF_DATA_REVIEW"}, sort_keys=True)
                       + "\n").encode("ascii")
    require(outer_stdout == expected_stdout, "entire original observer stdout")
    del elf["report_projection"]
    return {"name": name, "source": module["source"], "spec": identity(spec_raw),
            "report": identity(report_raw), "paired_outputs": [identity(x) for x in outputs],
            "inner_stderr": [identity(x) for x in errors],
            "outer_stdout": identity(outer_stdout), "outer_stderr": identity(outer_stderr),
            "independent_ELF": elf, "complete_pair_directory": str(directory),
            "complete_pair_files": sorted(expected_files),
            "original_compiler_calls_recorded": 2, "reviewer_compiler_calls": 0,
            "reviewer_target_executions": 0}


def review_campaign(root, plan, campaign_raw, driver_raw, campaign_stdout, campaign_stderr):
    campaign = parse_json(campaign_raw)
    manifest_raw = read(plan["candidate_manifest"]["path"], PINS["manifest"])
    manifest = parse_json(manifest_raw)
    authored = {r["path"]: r for r in manifest["modules"]}
    names = [m["name"] for m in plan["modules"]]
    require(len(authored) == len(names) == len(set(names)) == 9
            and sum(m["source"]["bytes"] for m in plan["modules"]) == 554172,
            "complete fixed nine-source plan")
    require(plan["source_snapshot"] == SOURCE_COMMIT and plan["root"] == str(root),
            "original fixed source snapshot and local root")
    require(identity(driver_raw) == DRIVER_PIN, "complete final reviewed driver source")
    expected_keys = {"schema", "status", "source_snapshot", "plan", "method",
                     "planned_compiler_calls", "actual_compiler_calls", "verified_complete_pairs",
                     "work_seconds", "total_seconds", "pairs", "target_object_executions",
                     "native_units", "guest_boots", "old_producer_replays",
                     "all_original_data_postread_equal", "original_pair_file_count",
                     "original_pair_file_bytes", "one_set_object_bytes", "elapsed_seconds"}
    require(set(campaign) == expected_keys, "whole successful campaign report field set")
    require(campaign["schema"] == "heptakernel.next-nine-first-compiler-pairs.v1"
            and campaign["status"] == "ALL_NINE_ORIGINAL_COMPILER_PAIRS_ACCEPTED"
            and campaign["source_snapshot"] == SOURCE_COMMIT
            and campaign["plan"] == PINS["plan"] and campaign["method"] == DRIVER_PIN,
            "original campaign provenance and complete success scope")
    for key, value in (("planned_compiler_calls", 18), ("actual_compiler_calls", 18),
                       ("verified_complete_pairs", 9), ("work_seconds", 210),
                       ("total_seconds", 240), ("target_object_executions", 0),
                       ("native_units", 0), ("guest_boots", 0), ("old_producer_replays", 0),
                       ("original_pair_file_count", 108)):
        require(type(campaign[key]) is int and campaign[key] == value, "campaign fixed integer " + key)
    require(campaign["all_original_data_postread_equal"] is True, "original complete readback declaration")
    require(type(campaign["elapsed_seconds"]) in (float, int)
            and 0 <= campaign["elapsed_seconds"] < 240, "recorded complete original time bound")
    require(type(campaign["pairs"]) is list and [r["name"] for r in campaign["pairs"]] == names,
            "all nine original pairs in fixed order")
    expected_row_keys = {"name", "spec", "spec_identity", "argv", "observer_invocations",
                         "started_seconds", "terminal", "accepted", "pid", "timed_out",
                         "finished_seconds", "stdout", "stderr", "output", "pair_report"}
    expected_terminal_keys = {"returncode", "waitid_code", "waitid_status", "owned_pid",
                              "no_live_group_members_before_leader_reap"}
    results = []
    original_paths = set()
    expected_stdout_lines = []
    previous_finish = 0
    for module, row in zip(plan["modules"], campaign["pairs"]):
        name = module["name"]
        require(set(row) == expected_row_keys, "complete original pair row")
        directory = root / "pairs" / name
        spec_path = root / "specs" / (name + ".json")
        stdout_path = root / (name + ".stdout")
        stderr_path = root / (name + ".stderr")
        result = review_pair(module, spec_path, directory, stdout_path, stderr_path, plan, authored)
        expected_argv = [plan["interpreter"]["path"], "-I", "-S", "-B", plan["observer"]["path"],
                         "--spec", str(spec_path), "--output", str(directory)]
        expected_spec = {"schema": "heptakernel.ready-selector-kernel-module-pair.v1",
                         "kind": "kernel_object", "compiler": plan["compiler"],
                         "source": module["source"], "expected_exports": ["f0"]}
        require(row["spec"] == expected_spec and row["spec_identity"] == result["spec"]
                and row["argv"] == expected_argv, "complete original observer launch record")
        require(type(row["observer_invocations"]) is int and row["observer_invocations"] == 1
                and row["accepted"] is True and row["timed_out"] is False,
                "one accepted original observer invocation without timeout")
        terminal = row["terminal"]
        require(type(terminal) is dict and set(terminal) == expected_terminal_keys,
                "complete original owned-leader terminal")
        for key, value in (("returncode", 0), ("waitid_code", 1), ("waitid_status", 0)):
            require(type(terminal[key]) is int and terminal[key] == value, "normal original leader exit " + key)
        require(type(row["pid"]) is int and row["pid"] > 0
                and type(terminal["owned_pid"]) is int and terminal["owned_pid"] == row["pid"]
                and terminal["no_live_group_members_before_leader_reap"] is True,
                "original group custody terminal")
        start, finish = row["started_seconds"], row["finished_seconds"]
        require(type(start) in (int, float) and type(finish) in (int, float)
                and previous_finish <= start < 210 and start <= finish <= campaign["elapsed_seconds"],
                "ordered original work intervals within the single recorded deadline")
        previous_finish = finish
        require(row["stdout"] == result["outer_stdout"] and row["stderr"] == result["outer_stderr"]
                and row["output"] == result["paired_outputs"][0]
                and row["pair_report"] == result["report"], "whole original campaign data joins")
        result.update(original_terminal=terminal, original_argv=expected_argv,
                      original_started_seconds=start, original_finished_seconds=finish)
        results.append(result)
        original_paths.update(str(directory / name) for name in result["complete_pair_files"])
        original_paths.update((str(spec_path), str(stdout_path), str(stderr_path)))
        expected_stdout_lines.append(json.dumps({"pair": name, "status": "ORIGINAL_PAIR_ACCEPTED",
                                                "output": result["paired_outputs"][0],
                                                "compiler_calls": 2}, sort_keys=True))
    object_bytes = sum(r["paired_outputs"][0]["bytes"] for r in results)
    text_bytes = sum(r["independent_ELF"]["text"]["bytes"] for r in results)
    source_bytes = sum(r["source"]["bytes"] for r in results)
    require(len(original_paths) == 108
            and campaign["original_pair_file_bytes"] == sum(len(CACHE[p]) for p in original_paths)
            and campaign["one_set_object_bytes"] == object_bytes and source_bytes == 554172,
            "complete original pair file and object/source aggregate sizes")
    expected_stdout_lines.append(json.dumps({"status": campaign["status"], "verified_complete_pairs": 9,
                                            "compiler_calls": 18, "one_set_object_bytes": object_bytes,
                                            "elapsed_seconds": campaign["elapsed_seconds"],
                                            "target_object_executions": 0}, sort_keys=True))
    require(campaign_stdout == ("\n".join(expected_stdout_lines) + "\n").encode("ascii")
            and campaign_stderr == b"", "complete original driver stdout and empty stderr")
    require(campaign_raw == (json.dumps(campaign, sort_keys=True, indent=2) + "\n").encode("ascii"),
            "whole original final campaign serialization")
    require(not (root / "first-failure.json").exists()
            and not (root / "campaign-report.json.tmp").exists(), "no saved first-failure or unfinished report")
    start_raw = read(root / "campaign-started.json")
    start_record = parse_json(start_raw)
    require(set(start_record) == {"plan", "method", "utc", "planned_compiler_calls"}
            and start_record["plan"] == PINS["plan"] and start_record["method"] == DRIVER_PIN
            and type(start_record["planned_compiler_calls"]) is int
            and start_record["planned_compiler_calls"] == 18
            and type(start_record["utc"]) is str, "whole original one-shot start record")
    return {"modules": results, "original_compiler_calls_recorded": 18,
            "one_set_object_bytes": object_bytes, "both_sets_object_bytes": object_bytes * 2,
            "one_set_text_bytes": text_bytes, "source_bytes": source_bytes,
            "original_pair_file_count": len(original_paths),
            "original_pair_file_bytes": sum(len(CACHE[p]) for p in original_paths),
            "campaign_elapsed_seconds_recorded": campaign["elapsed_seconds"],
            "all_original_leaders_recorded_normal_exit_and_group_cleanup": True,
            "start_record": identity(start_raw), "campaign_report": identity(campaign_raw),
            "complete_campaign_stdout": identity(campaign_stdout),
            "complete_campaign_stderr": identity(campaign_stderr),
            "interpreter_identity_is_fixed_plan_reference_not_recomputed_by_this_reader": True}


TASK_ROOT = Path("/tmp/heptakernel-8180-next-nine-compile-01")
PEER_ROOT = Path("/tmp/heptakernel-8180-next-nine-pair-data-peer-r-01")
ORIGINAL_EXECUTION_PIN = {"bytes":3044,"sha256":"3810125c255d9746c063e24c1a886a6648e6cf1d70ff44869ca8bd4b50a71593","git_blob":"7de0a8956adbb063e8bd65fcde3d79c74f4c18f3"}

def main():
    require(sys.implementation.name == "cpython" and sys.platform == "linux"
            and sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode
            and not sys.flags.optimize and __debug__, "isolated CPython data-only reader")
    own_path = Path(__file__).absolute()
    method_raw = read(own_path)
    plan_raw = read(TASK_ROOT / "compile-plan.json", PINS["plan"])
    plan = parse_json(plan_raw)
    require(plan["schema"] == "heptakernel.next-nine-local-compile-plan.v1"
            and plan["source_snapshot"] == SOURCE_COMMIT and plan["root"] == str(TASK_ROOT),
            "complete fixed original plan")
    require(plan["work_budget_seconds"] == 210 and plan["total_budget_seconds"] == 240
            and plan["compiler_calls_maximum"] == 18 and plan["first_failure_stops"] is True
            and plan["object_execution"] is False, "fixed compilation-only extent")
    driver_raw = read(TASK_ROOT / "compile-once-v2.py", DRIVER_PIN)
    execution_raw = read(TASK_ROOT / "original-execution.json", ORIGINAL_EXECUTION_PIN)
    execution = parse_json(execution_raw)
    require(execution["schema"] == "heptakernel.next-nine-original-tool-execution.v1"
            and execution["source_snapshot"] == SOURCE_COMMIT, "original tool receipt scope")
    launch = execution["launch"]
    expected_command = "bash -o noclobber -c 'exec " + plan["interpreter"]["path"] + " -I -S -B " + str(TASK_ROOT / "compile-once-v2.py") + " > " + str(TASK_ROOT / "campaign.stdout") + " 2> " + str(TASK_ROOT / "campaign.stderr") + "'"
    require(launch["command"] == expected_command and launch["root"] == str(TASK_ROOT)
            and launch["driver"] == DRIVER_PIN and launch["plan"] == PINS["plan"]
            and launch["new_compiler_calls_planned"] == 18 and launch["retries"] == 0,
            "complete original once-only launch recipe")
    initial, terminal = execution["initial"], execution["original_terminal"]
    require(initial["chunk_id"] == "8fabd2" and type(initial["session_id"]) is int
            and initial["session_id"] == 68002 and "exit_code" not in initial
            and initial["output"] == "" and initial["original_token_count"] == 0,
            "exact original yielded tool call")
    require(terminal["chunk_id"] == "51c18d" and type(terminal["exit_code"]) is int
            and terminal["exit_code"] == 0 and "session_id" not in terminal
            and terminal["output"] == "" and terminal["original_token_count"] == 0,
            "exact original terminal from the same retained session")
    require(execution["kernel_objects_only_read_as_data"] is True
            and execution["actual_compiler_calls"] == 18
            and execution["actual_observer_invocations"] == 9
            and execution["verified_complete_pairs"] == 9, "original scope totals")
    for key in ("target_object_executions", "native_units", "guest_boots", "producer_retries"):
        require(type(execution[key]) is int and execution[key] == 0, "original nonexecution boundary")
    expected_driver_files = {"campaign-report.json", "campaign.stdout", "campaign.stderr"}
    require(set(execution["original_driver_files"]) == expected_driver_files,
            "complete outer stream and report inventory")
    driver_files = {name: read(TASK_ROOT / name, execution["original_driver_files"][name])
                    for name in sorted(expected_driver_files)}
    analysis = review_campaign(TASK_ROOT, plan, driver_files["campaign-report.json"], driver_raw,
                               driver_files["campaign.stdout"], driver_files["campaign.stderr"])
    require(analysis["campaign_elapsed_seconds_recorded"] == execution["elapsed_controller_seconds"]
            and analysis["original_pair_file_bytes"] == 9328988
            and analysis["one_set_object_bytes"] == 476296, "original tool totals versus actual full reads")
    preparation = execution["compiler_data_preparation"]
    prepare_source = read(TASK_ROOT / "read-data-inputs.py")
    require(identity(prepare_source)["git_blob"] == preparation["method_git_blob"]
            == "3fa501cbfa52c927ee2292cb595608ef22637448",
            "complete original data-restoration method identity, not imported")
    prepare_terminal = preparation["original_terminal"]
    require(prepare_terminal["chunk_id"] == "93413d" and type(prepare_terminal["exit_code"]) is int
            and prepare_terminal["exit_code"] == 0 and prepare_terminal["output"] == ""
            and preparation["original_files_verified"] == 34
            and preparation["original_file_bytes"] == 4057718
            and preparation["compiler_calls"] == 0, "original data-restoration terminal reference")
    require(read(TASK_ROOT / "data-readback.stderr") == b"", "complete original restoration stderr")
    read(TASK_ROOT / "data-readback.stdout")
    read(TASK_ROOT / "data-readback.json")
    for path, raw in list(CACHE.items()):
        after, mode = read_regular(path)
        require(after == raw and INPUT_ROWS[path]["mode"] == format(mode, "04o"),
                "all input/object/report/method bytes and modes unchanged on full postread")
    for row in analysis["modules"]:
        directory = Path(row["complete_pair_directory"])
        require({p.name for p in directory.iterdir()} == set(row["complete_pair_files"]),
                "all nine complete scene inventories unchanged")
    inventory = [INPUT_ROWS[p] for p in sorted(INPUT_ROWS)]
    result = {"schema": "heptakernel.next-nine-original-pairs-independent-data-review.v1",
              "status": "ALL_NINE_ORIGINAL_PAIRS_AND_COMPLETE_CANONICAL_ELF_BYTES_VERIFIED",
              "method": identity(method_raw), "source_snapshot": SOURCE_COMMIT,
              "plan": PINS["plan"], "driver": DRIVER_PIN, "observer": PINS["observer"],
              "compiler": PINS["compiler"], "authored_candidate_manifest": PINS["manifest"],
              "original_execution": identity(execution_raw), "original_initial_tool_record": initial,
              "original_final_tool_record": terminal,
              "prior_ELF_parser_source_git_blob": "8863825808cb6cb76d5f7da4bc825f4ebb6cd7fc",
              "prior_data_parser_was_copied_not_imported_or_executed": True,
              "whole_input_file_count": len(inventory),
              "whole_input_file_bytes": sum(r["bytes"] for r in inventory),
              "all_whole_inputs_and_modes_postread_unchanged": True,
              "all_nine_scene_inventories_postread_unchanged": True,
              "all_nontext_ELF_bytes_reconstructed": True,
              "all_text_bytes_hashed_and_equal_in_each_pair": True,
              "all_objects_ET_REL_x86_64_with_exact_public_export_f0": True,
              "all_objects_have_empty_nonexecutable_GNU_stack_marker": True,
              "all_objects_have_zero_undefined_symbols_and_relocation_records": True,
              "reviewer_producer_invocations": 0, "reviewer_compiler_invocations": 0,
              "reviewer_object_native_or_guest_executions": 0,
              "loaded_stack_permissions_observed": False,
              "source_to_machine_semantic_equivalence_proved": False,
              "new_static_stack_bound_proved": False, "runtime_qualified": False,
              "limits": ["The copied strict ELF parser is independently applied to new original bytes; this is not a second independent parser implementation.",
                         "Complete .text bytes are hashed and equal within each pair; instructions are not decoded or executed.",
                         "The .note.GNU-stack marker does not observe loaded runtime stack permissions.",
                         "Recorded original process cleanup and timing are checked as receipts; this reader does not rerun or supervise the producer.",
                         "This compilation and saved-data observation does not establish ready scheduling runtime behavior, guest boot, whole-kernel parity, or renewed stack authority."],
              **analysis, "complete_input_inventory": inventory}
    raw = (json.dumps(result, sort_keys=True, indent=2) + "\n").encode("ascii")
    require(len(raw) <= MAX_FILE, "complete bounded new data result")
    out = PEER_ROOT / "data-result.json"
    fd = os.open(out, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    try:
        remaining = memoryview(raw)
        while remaining:
            n = os.write(fd, remaining)
            require(n > 0, "complete result write")
            remaining = remaining[n:]
        os.fsync(fd)
    finally:
        os.close(fd)
    saved, mode = read_regular(out)
    require(saved == raw and mode == 0o600, "complete new result readback")
    print(json.dumps({"status": result["status"], "result": identity(raw),
                      "module_count": 9, "original_compiler_calls_recorded": 18,
                      "one_set_object_bytes": result["one_set_object_bytes"],
                      "one_set_text_bytes": result["one_set_text_bytes"],
                      "whole_input_files": result["whole_input_file_count"],
                      "reviewer_compiler_invocations": 0,
                      "reviewer_target_executions": 0}, sort_keys=True))

if __name__ == "__main__":
    main()
