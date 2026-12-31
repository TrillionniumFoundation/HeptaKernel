#!/usr/bin/python3
import hashlib,json,os,sys
from pathlib import Path
ROOT=Path("/tmp/heptakernel-0095-poll0-dispatch-desktop-native-r1")
WORK=ROOT/"worktree";OUT=ROOT/"stack-diagnostic-r1"
sys.path[:0]=[str(WORK/"tests"),str(WORK/"tools")]
import hia_primitives_native as native
import linux_ucs2_v1_replay_audit as audit
from hia_link_scalar_support import elf
REPORT_SHA="5a54fedef3893cc14575abd61fddc11a35fc7931a2a1ceab3a4d19ecbe3e46a2"
def sha(b):return hashlib.sha256(b).hexdigest()
raw=(ROOT/"native-build-r1/report.json").read_bytes()
if sha(raw)!=REPORT_SHA:raise ValueError("failed report identity")
built=json.loads(raw)
if built["status"]!="FAIL" or built["error"]!="ValueError('Stack policy exceeded')":raise ValueError("failed stage")
paths={k:r["file"]["path"] for k,r in built["libraries"].items()}
if set(paths)!={"candidate","original"}:raise ValueError("two original ELF inputs")
OUT.mkdir(mode=0o755)
decoder=native.trusted_decoder()
guard=audit.ReplayAudit(paths,decoder,native.stack.decode,event_path=OUT/"execution-audit.jsonl")
result={"schema":"heptakernel.poll-zero-dispatch-stack-diagnostic.v1","status":"DIAGNOSTIC_ONLY",
        "failed_build_report_sha256":REPORT_SHA,"stack_limit_unchanged":65536,
        "libraries":{},"new_compilers":0,"new_subject_calls":0,"new_subject_library_loads":0,"guests":0}
with guard:
    policy=native.stack.load_policy();result["policy"]=policy
    for name,row in built["libraries"].items():
        data=Path(row["file"]["path"]).read_bytes()
        if len(data)!=row["file"]["bytes"] or sha(data)!=row["file"]["sha256"]:raise ValueError("ELF changed")
        linked=elf(data);section=linked["sections"][".text"]
        public={n for n,x in linked["symbols"].items() if x["info"]==18 and x["section"]==section["index"]}
        if public!=set(row["exports"]):raise ValueError("export set")
        instructions=native.stack.decode(section["data"],section["address"],decoder["path"])
        symbols={n:x["value"] for n,x in linked["symbols"].items()};names={v:k for k,v in symbols.items()}
        rows=[]
        for export in row["exports"]:
            analyzer=native.stack.Analyzer(instructions,[(section["address"],section["address"]+section["size"])],symbols,-1,65536)
            try:
                bound=analyzer.function(symbols[export])
                needed=policy["minimum_capacity_multiple"]*(bound["bytes"]+8)+policy["additional_reserve_bytes"]
                chain=[{"address":a,"symbol":names.get(a),"derived_bytes":analyzer.functions.get((a,"native"),{}).get("bytes")} for a in bound.get("chain",[])]
                rows.append({"export":export,"body_bytes":bound["bytes"],"required_stack_bytes":needed,
                    "return_sites":bound["return_sites"],"handoff_sites":len(analyzer.handoff_sites),
                    "fits_unchanged_limit":bool(needed<=65536 and bound["return_sites"]>0 and not analyzer.handoff_sites),
                    "longest_chain":chain})
            except Exception as e:rows.append({"export":export,"fits_unchanged_limit":False,"analysis_error":repr(e)})
        result["libraries"][name]={"file":row["file"],"text_sha256":sha(section["data"]),"exports":rows}
        if sha(Path(row["file"]["path"]).read_bytes())!=row["file"]["sha256"]:raise ValueError("ELF changed after analysis")
result["execution_audit"]=guard.receipt()
if result["execution_audit"]["static_decoder_subprocess_attempts"]!=2:raise ValueError("decoder count")
if sha((ROOT/"native-build-r1/report.json").read_bytes())!=REPORT_SHA:raise ValueError("original report changed")
result["status"]="REJECTED_STACKS_MEASURED_WITHOUT_EXECUTION"
with (OUT/"report.json").open("x") as f:json.dump(result,f,indent=2,sort_keys=True);f.write("\n");f.flush();os.fsync(f.fileno())
print(json.dumps({"status":result["status"],"failures":{k:sum(not r["fits_unchanged_limit"] for r in v["exports"]) for k,v in result["libraries"].items()}}))
