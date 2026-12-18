import gzip,hashlib,json,re,sys,time,traceback
from pathlib import Path
TASK=Path(__file__).resolve().parent
SOURCE=Path("/data/heptakernel-284970-build/brk-coordinator-native-03/source")
sys.path[:0]=[str(SOURCE/"tools"),str(SOURCE/"tests")]
def identity(path):
 path=Path(path).resolve();raw=path.read_bytes()
 return dict(path=str(path),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
def save(path,value):path.write_text(json.dumps(value,indent=2,sort_keys=True)+"\n")
report=dict(schema="heptakernel.brk-coordinator-stack-analysis.v1",status="FAIL",started_ns=time.time_ns(),
 native_entrypoint_executions=0,guest_executions=0,source_changes=0)
try:
 import disk_init_brk_coordinator_build_support as native
 rp=Path("/data/heptakernel-284970-build/brk-coordinator-native-03/output/native/report.json")
 before=identity(rp);built=native.verify_saved(rp)
 parsed=native.elf(Path(built["library"]["path"]).read_bytes());section=parsed["sections"][".text"]
 symbols={n:r["value"] for n,r in parsed["symbols"].items()}
 instructions=native.stack.decode(section["data"],section["address"],Path(built["tools"]["objdump"]["path"]))
 analyzer=native.stack.Analyzer(instructions,[(section["address"],section["address"]+section["size"])],symbols,-1,65536)
 measured={n:analyzer.function(symbols[n]) for n in native.EXPORTS}
 object_functions={}
 for name,textrow in zip(native.OBJECT_ORDER,built["native_text_binding"]["all_object_text"],strict=True):
  raw=native.elf(Path(built["selected_objects"][name]["path"]).read_bytes())
  object_functions[name]=[dict(symbol=n,value=r["value"],linked_value=textrow["base"]+r["value"],size=r.get("size"))
   for n,r in raw["symbols"].items() if r.get("section")==raw["sections"][".text"].get("index") or r["value"]<textrow["text_bytes"]]
 names={}
 for name,rows in object_functions.items():
  for row in rows:names.setdefault(row["linked_value"],[]).append(name+":"+row["symbol"])
 authored=built["binding"]["contract"]["source_functions"]
 for row in object_functions["coordinator"]:
  match=re.fullmatch(r"f([0-9]+)",row["symbol"])
  if match and int(match[1])<len(authored):names.setdefault(row["linked_value"],[]).append("HIA:"+authored[int(match[1])])
 chains={}
 for name,measure in measured.items():
  rows=[]
  for index,address in enumerate(measure["chain"]):
   fn=analyzer.functions[(address,"native")]
   next_address=measure["chain"][index+1] if index+1<len(measure["chain"]) else None
   peak=[call for call in fn["calls"] if call["target"]==next_address and call["bound"]==fn["bytes"]]
   rows.append(dict(address=address,names=names.get(address,[]),transitive_stack_bytes=fn["bytes"],
      first_instructions=[dict(address=at,operation=instructions[at].operation,operands=instructions[at].operands,
          hex=instructions[at].raw.hex()) for at in sorted(instructions) if address<=at<address+24],
      next_peak_calls=peak))
  chains[name]=rows
 functions=[dict(row,names=names.get(address,[])) for (address,mode),row in sorted(analyzer.functions.items())]
 save(TASK/"functions.json",functions);save(TASK/"object-symbols.json",object_functions)
 failure=Path("/data/heptakernel-284970-build/brk-coordinator-host-01/output")
 with gzip.open(failure/"native-trace.jsonl.gz","rt") as handle:observed=[json.loads(x) for x in handle]
 first,last=observed[-2:];diffs=[]
 for index,(a,b) in enumerate(zip(first["roots"],last["roots"],strict=True)):
  a,b=bytes.fromhex(a),bytes.fromhex(b);changed=[i for i,(x,y) in enumerate(zip(a,b,strict=True)) if x!=y]
  spans=[]
  for at in changed:
   if spans and spans[-1][1]==at:spans[-1][1]+=1
   else:spans.append([at,at+1])
  diffs.append(dict(root=index,changed_bytes=len(changed),spans=spans))
 report.update(status="PASS",native_report=before,library=built["library"],critical_chains=chains,
  functions=identity(TASK/"functions.json"),object_symbols=identity(TASK/"object-symbols.json"),
  host01_original_report=identity(failure/"report.json"),host01_trace=identity(failure/"native-trace.jsonl.gz"),
  host01_completed_calls=json.loads((failure/"report.json").read_bytes())["completed_native_calls"],
  host01_last_case=last["name"],host01_status=last["status"],host01_observed_changed_ranges=diffs)
 assert identity(rp)==before and identity(built["library"]["path"])==built["library"]
except BaseException as error:
 report.update(error=repr(error),traceback=traceback.format_exc());raise
finally:
 report["ended_ns"]=time.time_ns();save(TASK/"report.json",report)
 print(json.dumps(report,sort_keys=True),flush=True)
