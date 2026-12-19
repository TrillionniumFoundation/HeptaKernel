#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Fresh read-only identity join for three already completed compiler pairs.
No saved producer, compiler, helper, old test, or output object is executed.
"""
import hashlib
import json
import os
from pathlib import Path
import resource
import stat
import sys

FIXED = json.loads("{\"campaign\":{\"bytes\":25994,\"git_blob\":\"f449e73160bef2534e1fdb025e6e75f2cace8a4c\",\"sha256\":\"d0d2b330a95fa5092d335fc11f67840aef2fe8b3138131a4249e6c148e1efd99\"},\"original_execution\":{\"bytes\":3044,\"sha256\":\"3810125c255d9746c063e24c1a886a6648e6cf1d70ff44869ca8bd4b50a71593\"},\"sources\":{\"idle_compensation\":{\"bytes\":8458,\"sha256\":\"8f289e0ce1631ccdff67a72a9ac2143d050bf95a2d27bbcc6bfe5eed7ddd976f\",\"git_blob\":\"8ddaf43736f244d94782661d044a41f78b887597\"},\"reserved_compensation\":{\"bytes\":13279,\"sha256\":\"9f51708512ce86bfd181b732d005572f21a77426f929399e809c6dbd0f5c5d42\",\"git_blob\":\"574d30f973e47ae6a3259e565b92ab99b2b45c82\"},\"rollback_compose\":{\"bytes\":39522,\"sha256\":\"5ee2529be5d3daad431f88ed281aa29a7c7c56dbb563eb80133365f0d47b95e5\",\"git_blob\":\"e014856779b4f36a557de5aa940eb79acdb76fba\"}},\"outputs\":{\"idle_compensation\":{\"bytes\":7808,\"git_blob\":\"1a70f5f63ad45c9970f529eaf97f74bdb68cf0b6\",\"sha256\":\"9e5bae313df24b7b297d37ce744582ce88cc57b5d44c4af5985200116a1fb627\"},\"reserved_compensation\":{\"bytes\":12280,\"git_blob\":\"05c67498e3e06cdad1e5ef929b7442f60e614c0b\",\"sha256\":\"2424b94b99c3b8d852e2c0793ba7dbcd92e6b2c53de0c64390094159d9942ce5\"},\"rollback_compose\":{\"bytes\":33224,\"git_blob\":\"d7c7e7c75b70e36e57d93a25c3463620d51559b7\",\"sha256\":\"8f96ace33518c072a76c9c5bb95f2b4a31fdc8198d8626ea156f7ec3538d299a\"}}}")
ROOT = Path("/tmp/heptakernel-8180-next-nine-compile-01")
OUT = Path("/tmp/heptakernel-8180-next-nine-test-pins-k-01/pair-readback.json")

def need(ok, message):
    if not ok:
        raise ValueError(message)

def identity(raw):
    return {"bytes":len(raw), "sha256":hashlib.sha256(raw).hexdigest(),
            "git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}

def pin(raw, expected, label):
    got = identity(raw)
    need(all(got[key] == expected[key] for key in expected if key in got), "whole identity: "+label)
    return got

def json_data(raw):
    def pairs(items):
        result = {}
        for key,value in items:
            need(key not in result, "duplicate JSON member")
            result[key] = value
        return result
    return json.loads(raw.decode("utf-8"), object_pairs_hook=pairs)

def read_regular(path, cap=2 << 20):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        before = os.fstat(fd)
        need(stat.S_ISREG(before.st_mode) and before.st_size <= cap, "bounded regular input")
        raw = bytearray()
        while len(raw) <= cap:
            part = os.read(fd, min(65536, cap+1-len(raw)))
            if not part:
                break
            raw.extend(part)
        after = os.fstat(fd)
        need((before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns,before.st_ctime_ns) ==
             (after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns) and
             len(raw) == before.st_size, "stable complete input")
        return bytes(raw)
    finally:
        os.close(fd)

def main():
    need(sys.implementation.name == "cpython" and sys.flags.isolated == 1 and
         sys.flags.no_site == 1 and sys.flags.dont_write_bytecode == 1 and
         sys.flags.optimize == 0 and __debug__, "isolated CPython source-data read")
    resource.setrlimit(resource.RLIMIT_CPU, (30,30))
    resource.setrlimit(resource.RLIMIT_AS, (128 << 20,128 << 20))
    resource.setrlimit(resource.RLIMIT_FSIZE, (1 << 20,1 << 20))
    cache = {}
    def take(name, expected=None):
        need(name not in cache and not name.startswith("/") and
             all(x not in ("",".","..") for x in name.split("/")), "unique relative saved input")
        raw = read_regular(ROOT/name)
        cache[name] = raw
        if expected is not None:
            pin(raw, expected, name)
        return raw

    campaign = json_data(take("campaign-report.json", FIXED["campaign"]))
    execution = json_data(take("original-execution.json", FIXED["original_execution"]))
    need(execution["original_terminal"]["chunk_id"] == "51c18d" and
         execution["original_terminal"]["exit_code"] == 0 and
         execution["initial"]["chunk_id"] == "8fabd2" and
         execution["producer_retries"] == 0, "saved original controller terminal")
    need(campaign["status"] == "ALL_NINE_ORIGINAL_COMPILER_PAIRS_ACCEPTED" and
         campaign["actual_compiler_calls"] == campaign["planned_compiler_calls"] == 18 and
         campaign["verified_complete_pairs"] == 9 and campaign["all_original_data_postread_equal"] is True,
         "complete original campaign state")
    for key in ("native_units","guest_boots","target_object_executions","old_producer_replays"):
        need(campaign[key] == 0, "no original output execution")
    need(execution["original_driver_files"]["campaign-report.json"] == FIXED["campaign"],
         "saved terminal binds whole campaign")
    for name in ("campaign.stdout","campaign.stderr"):
        take(name, execution["original_driver_files"][name])
    need(cache["campaign.stderr"] == b"", "original controller stderr empty")

    results = []
    names = ("idle_compensation","reserved_compensation","rollback_compose")
    for name in names:
        rows = [row for row in campaign["pairs"] if row["name"] == name]
        need(len(rows) == 1, "one original pair")
        row = rows[0]
        need(row["accepted"] is True and row["timed_out"] is False and row["observer_invocations"] == 1 and
             row["terminal"]["returncode"] == 0 and row["terminal"]["waitid_code"] == 1 and
             row["terminal"]["waitid_status"] == 0 and
             row["terminal"]["no_live_group_members_before_leader_reap"] is True,
             "original pair terminal")
        pair = Path("pairs")/name
        need({p.name for p in (ROOT/pair).iterdir()} ==
             {"compiler","input.hepta","observer.py","output-1","output-2","report.json","spec.json","stderr-1","stderr-2"},
             "complete nine-file original pair")
        report_raw = take(str(pair/"report.json"), row["pair_report"])
        report = json_data(report_raw)
        spec_raw = take(str(pair/"spec.json"), row["spec_identity"])
        need(take("specs/"+name+".json", row["spec_identity"]) == spec_raw, "whole saved spec copies")
        spec = json_data(spec_raw)
        need(spec == row["spec"] == report["spec"] and report["spec_identity"] == row["spec_identity"],
             "whole source/compiler request relation")
        source = FIXED["sources"][name]
        need({key:spec["source"][key] for key in source} == source, "candidate source pin")
        take(str(pair/"compiler"), spec["compiler"])
        take(str(pair/"input.hepta"), source)
        take(str(pair/"observer.py"), report["observer"])
        need(report["status"] == "PASS_COMPILATION_PAIR_AND_ELF_DATA_REVIEW" and
             report["first_failure"] is None and report["actual_compiler_calls"] == 2 and
             report["planned_compiler_calls"] == 2 and report["identical_outputs"] is True and
             report["complete_inputs_outputs_postchecked"] is True and
             report["kind"] == "kernel_object" and len(report["commands"]) == 2,
             "original pair report")
        need(report["output"] == row["output"] == FIXED["outputs"][name], "actual object expectation")
        outputs = []
        for ordinal in (1,2):
            output = take(str(pair/("output-"+str(ordinal))), FIXED["outputs"][name])
            stderr = take(str(pair/("stderr-"+str(ordinal))))
            outputs.append(output)
            command = report["commands"][ordinal-1]
            need(command["ordinal"] == ordinal and command["attempted"] is True and command["returncode"] == 0 and
                 command["argv"] == [str(ROOT/pair/"compiler")] and
                 command["cwd"] == str(ROOT/pair) and command["environment"] == {"PATH":""},
                 "exact original compile command")
            need(command["stdin"] == source and command["stdout"] == identity(output) and
                 command["stderr"] == identity(stderr) and stderr == b"", "whole original command streams")
        need(outputs[0] == outputs[1], "complete pair object bytes equal")
        for stream in ("stdout","stderr"):
            take(name+"."+stream, row[stream])
        need(cache[name+".stderr"] == b"", "original observer stderr empty")
        for key in ("kernel_object_executions","native_units","guest_boots","old_workflows_invoked"):
            need(report[key] == 0, "original report scope")
        results.append({"name":name,"source":source,"output":identity(outputs[0]),
                        "complete_pair_bytes_equal":True,"pair_report":identity(report_raw),
                        "original_terminal":row["terminal"],"old_test_expected_digest":identity(outputs[0])["sha256"]})

    for name,raw in cache.items():
        need(read_regular(ROOT/name) == raw, "all original bytes postread unchanged")
    method_raw = read_regular(Path(__file__))
    result = {"schema":"heptakernel.ready-secondary-object-pins-original-data-review.v1",
              "status":"THREE_COMPLETE_ORIGINAL_OBJECT_PAIRS_BOUND",
              "method":identity(method_raw),"campaign":FIXED["campaign"],
              "original_execution":identity(cache["original-execution.json"]),
              "saved_original_compiler_calls_in_three_pairs":6,
              "reader_compiler_calls":0,"reader_object_executions":0,"old_test_executions":0,
              "files":[{"path":key,**identity(value)} for key,value in sorted(cache.items())],
              "file_count":len(cache),"file_bytes":sum(map(len,cache.values())),
              "all_complete_inputs_postread_equal":True,"pairs":results,
              "scope":"Whole bytes, original terminals and source/command identities only; no independent machine semantics or native runtime qualification."}
    encoded = (json.dumps(result,indent=2,sort_keys=True)+"\n").encode()
    fd = os.open(OUT, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd,"wb",closefd=False) as stream:
            need(stream.write(encoded) == len(encoded), "complete new data report write")
            stream.flush()
            os.fsync(fd)
    finally:
        os.close(fd)
    need(read_regular(OUT) == encoded, "new data report full readback")
    print(json.dumps({"status":result["status"],"report":identity(encoded),"files":len(cache),
                      "pairs":len(results),"reader_compiler_or_object_calls":0},sort_keys=True))

if __name__ == "__main__":
    main()
