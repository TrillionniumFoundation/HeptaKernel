#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
import argparse,json,random,statistics,struct,tempfile
from pathlib import Path
from linux_string_native_v1 import ROOT,COMPILER_SHA,sha,run,MASK,INVALID
from linux_string_move_native_v1 import native,link
import linux_string_choices_literal_native_v1 as prior
import linux_priority_arrays_stack_v1 as stack
from linux_string_choices_tree_v1 import S,O
def main():
 p=argparse.ArgumentParser();p.add_argument("--compiler",type=Path,required=True);p.add_argument("--report",type=Path,required=True);p.add_argument("--candidate",type=Path,default=ROOT/"src/linux_string_choices_tree_v1.hepta");a=p.parse_args();assert sha(a.compiler.read_bytes())==COMPILER_SHA
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp);libs={};strict={};stack.NAMES={"native_linux_string_choices_literal_v1"}
  for name,src,s,o in (("old",prior.SRC,prior.S,prior.O),("tree",a.candidate,S,O)):
   raw=src.read_bytes();assert sha(raw)==s;obj=native(a.compiler,raw);assert sha(obj)==o;(d/(name+".o")).write_bytes(obj);so=link(d,[d/(name+".o")],name+".so");st=stack.analyze(so,3);assert st["engineering_pass"]==1;strict[name]=st;libs[name]=so
  c=d/"c";c.mkdir();refs,pairs,forms,tu=prior.original(c)
  for i in range(3):libs["C"+str(i)]=c/("c"+str(i)+".so")
  rng=random.Random(20261224);vals=[0,1,2,127,255,256,1<<31,(1<<32)-1,1<<32,(1<<32)+1,1<<63,MASK]+[rng.getrandbits(64) for _ in range(128)]
  data=bytearray();counts=[0,0]
  for mode in range(23):
   for v in vals:
    want=(b"" if v==1 else b"s") if mode==22 else pairs[mode//2][0 if bool(v)^bool(mode&1) else 1]
    for cap in range(len(want)+4):
     rc=len(want) if cap>len(want) else INVALID;out=(want+b"\0").ljust(16,b"X") if rc!=INVALID else b"X"*16;counts[rc==INVALID]+=1
     data+=struct.pack("<QQQQ16s",mode,v,cap,rc,out)
  assert counts==[9660,17079];n=sum(counts);(d/"rows").write_bytes(data)
  exe=d/"bench";run("cc","-O2",Path(__file__).parent/"fixtures/linux_string_choices_tree_cost_v1/bench.c","-ldl","-o",exe)
  def sample(nm,g,reps):return json.loads(run("taskset","-c","8",exe,libs[nm],d/"rows",str(n),str(g),str(reps),str(int(nm.startswith("C")))))
  outputs=[]
  for grp in (0,1,2):
   checks={k:sample(k,grp,1) for k in libs};assert len({x["checksum"] for x in checks.values()})==1;groups=[]
   for i in range(6):
    order=["old","tree","C1","C1","tree","old"] if i%2==0 else ["C1","tree","old","old","tree","C1"]
    result=[dict(name=k,**sample(k,grp,8 if grp<2 else 32)) for k in order];assert len({x["checksum"] for x in result})==1
    med={k:statistics.mean(x["ns"] for x in result if x["name"]==k) for k in set(order)}
    groups.append(dict(samples=result,tree_over_old=med["tree"]/med["old"],tree_over_C=med["tree"]/med["C1"]))
   outputs.append(dict(group=grp,checks=checks,groups=groups,median_tree_over_old=statistics.median(g["tree_over_old"] for g in groups),median_tree_over_C=statistics.median(g["tree_over_C"] for g in groups)))
  report=dict(status="MEASURED_ORDINARY_LITERAL_CHOICES",scope="Anonymous fixed literal selector values only, original same-label C with matched cap check/NUL copy adapter. Original short no-write rows included; three invalid adapter-only semantic tests not timed. No real state, log, permission, system, or production.",compiler_sha256=COMPILER_SHA,host_CPU=8,rows=n,input_sha256=sha(data),original_C_source_sha256=tu,strict=strict,results=outputs,timed_calls=sum(x["calls"] for p in outputs for g in p["groups"] for x in g["samples"]),all_timed_outputs_and_poison_checked=True)
  a.report.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
if __name__=="__main__":main()
