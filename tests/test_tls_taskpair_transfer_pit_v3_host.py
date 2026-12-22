#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute ordinary retained-pair TLS guards and actual-IRQ geometry with controlled records."""
from __future__ import annotations
import argparse,ast,ctypes as C,gzip,json,re,secrets,shutil,struct,subprocess,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit("TLS pair host checks require assertions")
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tools"),str(ROOT/"tests")]
import tls_taskpair_transfer_pit_v3_build_support as native
import tls_taskpair_transfer_pit_v3_oracle as model
import test_disk_init_tls_owner as roots
sha,identity,elf=native.sha,native.identity,native.elf
SCHEMA="heptakernel.tls-taskpair-transfer-pit-v3-host.v1"

def bind_library(original,library):
    raw=Path(original).read_bytes();obj=elf(raw)
    final_raw=Path(library).read_bytes();final=elf(final_raw)
    assert struct.unpack_from("<HHI",final_raw,16)==(3,62,1)
    section=final["sections"][".text"]
    assert section["data"]==obj["sections"][".text"]["data"]
    for name in native.EXPORTS:
        assert final["symbols"][name]["value"]==section["address"]+obj["symbols"][name]["value"]
        assert final["symbols"][name]["size"]==obj["symbols"][name]["size"]
    assert {name for name,row in final["symbols"].items() if row["info"]==18}==set(native.EXPORTS)
    assert final["sections"][".hia.abi"]["data"]==obj["sections"][".hia.abi"]["data"]
    assert final["sections"][".hia.abi"]["flags"]==0
    assert not any(row["size"] for row in final["sections"].values() if row["type"] in (4,9))
    assert not any(row["name"] and row["section"]==0 for row in final["records"])
    decoder=Path(shutil.which("objdump")).resolve()
    instructions=native.frame.original.stack.decode(section["data"],section["address"],decoder)
    forbidden={"rdmsr","wrmsr","swapgs","syscall","sysret","sysretq","iret","iretq","cli","sti","hlt",
               "in","out","invlpg","lidt","lgdt","ltr","wrfsbase","wrgsbase","rdfsbase","rdgsbase",
               "int","int3","int1","vmmcall","vmcall"}
    for ins in instructions.values():
        assert ins.operation not in forbidden
        assert not re.search(r"\b(?:cs|ds|es|fs|gs|ss|cr[0-9]|dr[0-9])\b",ins.operands)
    return dict(complete_text_sha256=sha(section["data"]),complete_text_bytes=section["size"],
                metadata_sha256=sha(final["sections"][".hia.abi"]["data"]),
                privileged_instructions=0,decoder=identity(decoder),original_instruction_bytes_unchanged=True)


def inventory(output):
 return {str(p.relative_to(output)):identity(p) for p in sorted(output.rglob("*")) if p.is_file() and p!=output/"report.json"}
def source_paths():
 pending=[Path(__file__).resolve(),Path(model.__file__).resolve(),Path(roots.__file__).resolve()];seen=set()
 while pending:
  p=pending.pop().resolve()
  if p in seen:continue
  assert p.is_relative_to(ROOT);seen.add(p)
  for node in ast.walk(ast.parse(p.read_bytes())):
   names=[n.name for n in node.names] if isinstance(node,ast.Import) else [node.module] if isinstance(node,ast.ImportFrom) and node.module else []
   for name in names:
    suffix=Path(*name.split(".")).with_suffix(".py")
    for item in (ROOT/suffix,ROOT/"tools"/suffix,ROOT/"tests"/suffix):
     if item.is_file():pending.append(item)
 return sorted(seen)
def replay(report):
 output=Path(report["output"]);seed=(output/"seed.bin").read_bytes();assert len(seed)==32
 rows=model.cases(seed);saved={};positive=negative=reused=0
 counts={key:0 for key in model.OPERATIONS};partial=blocked=0
 with gzip.open(output/"calls.jsonl.gz","rt") as stream:
  for case,line in zip(rows,stream,strict=True):
   row=json.loads(line);status,after=model.prediction(case["operation"],case["before"],case["lengths"],case["slot"])
   for key in ("name","operation","slot","previous","fixture_updates"):assert row[key]==case[key]
   assert row["lengths"]==list(case["lengths"])
   assert row["before"]==[raw.hex() for raw in case["before"]]
   assert row["after"]==[roots.Root.guarded(raw).hex() for raw in after] and row["result"]==status
   assert len(row["pointers"])==5 and len(set(row["pointers"]))==5 and all(type(p) is int and p>0 for p in row["pointers"])
   if case["previous"]:
    prior=saved[case["previous"]]
    assert row["pointers"]==prior["pointers"]
    prior_raw=tuple(bytes.fromhex(value)[roots.GUARD:-roots.GUARD] for value in prior["after"])
    assert model.apply_changes(prior_raw,case["fixture_updates"])==case["before"];reused+=1
   else:
    assert case["fixture_updates"]==[]
    assert not set(row["pointers"]).intersection(p for prior in saved.values() for p in prior["pointers"])
   saved[case["name"]]=row;positive+=status==0;negative+=status!=0;counts[case["operation"]]+=1
   partial+=model.word(after[4],16)==9 and model.word(after[4],56)==1
   blocked+=case["name"].startswith("return-") and "-reject-" in case["name"]
 return dict(calls=len(rows),calls_by_entry=counts,accepted_data_controls=positive,refused_data_controls=negative,
  same_allocation_calls=reused,partial_write_possible_failed_controls=partial,failed_state_reentry_refusals=blocked,
  full_owner_word_drift_controls=sum(c["name"].startswith("frozen-") for c in rows),
  complete_backing_bytes=sum(sum(map(len,c["before"])) for c in rows),complete_guard_bytes=len(rows)*10*roots.GUARD,
  complete_saved_records=len(rows),synthetic_pair_activations=32,authenticated_task_origins=0,
  privileged_provider_calls=0,real_task_switches=0)
def verify(report):
 assert report["schema"]==SCHEMA and report["status"]=="PASS"
 output=Path(report["output"]);row=report["native_report"];assert identity(row["path"])==row
 built=native.verify(json.loads(Path(row["path"]).read_bytes()))
 assert report["object"]==built["object"]==identity(report["object"]["path"])
 assert set(report["sources"])=={str(p.relative_to(ROOT)) for p in source_paths()}
 for name,row in report["sources"].items():
  assert identity(ROOT/name)==row and (output/"inputs"/name).read_bytes()==(ROOT/name).read_bytes()
 payload=Path(report["object"]["path"]).read_bytes();prelink=native.frame.original.prelink
 assert (output/"admission/objects.bundle").read_bytes()==prelink.bundle([payload])
 graph=prelink.inspect_order([payload],(output/"admission/gate-output.bin").read_bytes())
 assert graph==report["admission"] and (graph["objects"],graph["records"],graph["calls"])==(1,9,0)
 assert identity(report["library"]["path"])==report["library"]
 assert bind_library(report["object"]["path"],report["library"]["path"])==report["text_binding"]
 assert replay(report)==report["observations"] and inventory(output)==report["artifacts"]
 assert report["loaded_text_reread"] is True
 assert report["host_privileged_calls"]==report["guest_executions"]==0
 assert report["standalone_success_authenticates_origin"] is report["runtime_qualified"] is False
 assert report["full_linux_acceptance"]=="HOLD"
 return report
def run(native_report,output):
 output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
 report=dict(schema=SCHEMA,status="FAIL",output=str(output),host_privileged_calls=0,guest_executions=0,
  standalone_success_authenticates_origin=False,runtime_qualified=False,full_linux_acceptance="HOLD")
 try:
  native_id=identity(native_report);built=native.verify(json.loads(Path(native_report).read_bytes()))
  sources={str(p.relative_to(ROOT)):identity(p) for p in source_paths()}
  for name in sources:
   p=output/"inputs"/name;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes((ROOT/name).read_bytes())
  obj=built["object"];library=output/"tls-taskpair-transfer-pit-v3.so"
  with native.frame.original.prelink.admitted_objects(output/"admission",[obj["path"]],[obj["sha256"]],built["core_compiler"]["path"]) as admitted:
   command=[shutil.which("ld"),"-shared","-Bsymbolic","--no-undefined","-z","noexecstack","-o",str(library),*map(str,admitted["paths"])]
   result=subprocess.run(command,pass_fds=admitted["descriptors"],capture_output=True,timeout=60)
   (output/"link.stdout").write_bytes(result.stdout);(output/"link.stderr").write_bytes(result.stderr)
   (output/"link-command.json").write_text(json.dumps(command)+"\n")
   assert result.returncode==0 and not result.stderr,result.stderr
   graph=admitted["inventory"];binding=bind_library(obj["path"],library)
  parsed=elf(library.read_bytes());section=parsed["sections"][".text"];loaded=C.CDLL(str(library));functions={}
  for operation,name in zip(model.OPERATIONS,native.EXPORTS,strict=True):
   fn=getattr(loaded,name);fn.argtypes=[C.c_void_p,C.c_uint64]*len(model.sizes(operation));fn.restype=C.c_uint64;functions[operation]=fn
  address=C.cast(functions["initialize"],C.c_void_p).value-parsed["symbols"][native.EXPORTS[0]]["value"]
  assert C.string_at(address+section["address"],section["size"])==section["data"]
  seed=secrets.token_bytes(32);(output/"seed.bin").write_bytes(seed);live={}
  with gzip.open(output/"calls.jsonl.gz","wt") as stream:
   for case in model.cases(seed):
    current=live[case["previous"]] if case["previous"] else tuple(roots.Root(raw) for raw in case["before"])
    for index,at,raw in case["fixture_updates"]:C.memmove(current[index].pointer+at,bytes.fromhex(raw),8)
    assert all(root.owner.raw==roots.Root.guarded(raw) for root,raw in zip(current,case["before"],strict=True))
    selected=model.indices(case["operation"],case["slot"])
    args=[v for index,length in zip(selected,case["lengths"],strict=True) for v in (current[index].pointer,length)]
    returned=functions[case["operation"]](*args)
    status,after=model.prediction(case["operation"],case["before"],case["lengths"],case["slot"])
    row={key:case[key] for key in ("name","operation","slot","previous","fixture_updates")}
    row.update(lengths=list(case["lengths"]),result=returned,pointers=[r.pointer for r in current],
     before=[r.hex() for r in case["before"]],after=[r.owner.raw.hex() for r in current])
    stream.write(json.dumps(row,sort_keys=True)+"\n")
    assert returned==status,(case["name"],returned,status)
    assert row["after"]==[roots.Root.guarded(raw).hex() for raw in after],case["name"]
    live[case["name"]]=current
  assert C.string_at(address+section["address"],section["size"])==section["data"]
  report.update(status="PASS",native_report=native_id,sources=sources,object=obj,admission=graph,
   library=identity(library),text_binding=binding,loaded_text_reread=True,observations=replay(report),artifacts=inventory(output))
  verify(report)
 except BaseException as error:report.update(status="FAIL",error=repr(error));raise
 finally:(output/"report.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
 return report
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for name in ("native-report","output","verify"):p.add_argument("--"+name,type=Path)
 a=p.parse_args()
 if a.verify:r=verify(json.loads(a.verify.read_bytes()))
 else:
  assert a.native_report and a.output;r=run(a.native_report,a.output)
 print(json.dumps(dict(status=r["status"],**r["observations"]),sort_keys=True))
if __name__=="__main__":main()
