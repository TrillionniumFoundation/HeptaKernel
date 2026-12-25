#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Identical fixed anonymous numerical records, checked cost only."""
import argparse,importlib.util,json,random,statistics,struct,tempfile
from pathlib import Path
from linux_string_native_v1 import ROOT,COMPILER_SHA,sha,run
from linux_string_move_native_v1 import native,link
import linux_priority_arrays_stack_v1 as stack
from linux_taus113_word_projection_fast_v1 import S,O,OLD_S,OLD_O
def main():
 p=argparse.ArgumentParser();p.add_argument("--compiler",type=Path,required=True);p.add_argument("--report",type=Path,required=True);p.add_argument("--candidate",type=Path,default=ROOT/"src/linux_taus113_word_projection_fast_v1.hepta");a=p.parse_args();assert sha(a.compiler.read_bytes())==COMPILER_SHA
 base=ROOT/"tests/linux_taus113_supplied_values_native_v1.py";assert sha(base.read_bytes())=="5726bcf82205105d1caaefa2b40c7fda376be8cac38f1719733e1c25062c18cb"
 spec=importlib.util.spec_from_file_location("base",base);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
 original=m.orig("lib/random32.c");step=m.function(original,b"u32 prandom_u32_state(");body=m.function(original,b"void prandom_bytes_state(")
 rng=random.Random(20261224);edge=[0,1,2,3,4,5,7,8,9,15,16,17,63,64,65,127,128,129,255,256,257,4093,4094,4095,4096]
 rows=[((0,0,0,0),n,q) for q in range(2) for n in edge]+[((m.MASK,)*4,n,q) for q in range(2) for n in edge]
 rows += [(tuple(rng.getrandbits(32) for _ in range(4)),n,q) for q in range(2) for n in range(129)]
 rows += [(tuple(rng.getrandbits(32) for _ in range(4)),rng.randrange(4097),i%2) for i in range(512)]
 data=bytearray()
 for row,n,q in rows:
  words=list(row);out=bytearray();remain=n
  while remain:
   v,words=m.model_step(words);take=min(remain,4);out+=v.to_bytes(4,"big" if q and take==4 else "little")[:take];remain-=take
  data+=struct.pack("<QQQQ4I",row[0]|row[1]<<32,row[2]|row[3]<<32,n,q,*words)+out
 assert len(rows)==870 and sum(n for _,n,_ in rows)==1151350
 F=Path(__file__).parent/"fixtures/linux_taus113_word_projection_cost_v1"
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp);(d/"rows").write_bytes(data);(d/"parts.inc").write_bytes(step+b"\n"+body+b"\n");libs={};strict={};stack.NAMES={"native_linux_taus113_supplied_bytes_v1"}
  for name,src,s,o in (("old",ROOT/"src/linux_taus113_supplied_bytes_v1.hepta",OLD_S,OLD_O),("fast",a.candidate,S,O)):
   raw=src.read_bytes();assert sha(raw)==s;obj=native(a.compiler,raw);assert sha(obj)==o;(d/(name+".o")).write_bytes(obj);so=link(d,[d/(name+".o")],name+".so");st=stack.analyze(so,3);assert st["engineering_pass"]==1;strict[name]=st;libs[name]=so
  for q in (0,1):
   for name,flags in (("C0",["-O0"]),("C2",["-O2"]),("CUB",["-O2","-fsanitize=undefined","-fno-sanitize-recover=undefined"])):
    so=d/(name+str(q)+".so");run("cc","-shared","-fPIC","-fno-builtin",*flags,"-I"+str(d),"-DORDER="+str(q),F/"reference.c","-o",so);libs[name+str(q)]=so
  exe=d/"bench";run("cc","-O2",F/"bench.c","-ldl","-o",exe)
  def sample(n,q,reps):return json.loads(run("taskset","-c","8",exe,libs[n+str(q) if n.startswith("C") else n],d/"rows",str(len(rows)),str(q),str(reps),"reference" if n.startswith("C") else "native_linux_taus113_supplied_bytes_v1"))
  outputs=[]
  for q in (0,1):
   checks={n:sample(n,q,1) for n in ("old","fast","C0","C2","CUB")};assert len({x["checksum"] for x in checks.values()})==1;groups=[]
   for i in range(6):
    order=["old","fast","C2","C2","fast","old"] if i%2==0 else ["C2","fast","old","old","fast","C2"]
    result=[dict(name=n,**sample(n,q,8)) for n in order];assert len({x["checksum"] for x in result})==1
    med={n:statistics.mean(x["ns"] for x in result if x["name"]==n) for n in set(order)}
    groups.append(dict(samples=result,fast_over_old=med["fast"]/med["old"],fast_over_C=med["fast"]/med["C2"]))
   outputs.append(dict(order=q,checks=checks,groups=groups,median_fast_over_old=statistics.median(g["fast_over_old"] for g in groups),median_fast_over_C=statistics.median(g["fast_over_C"] for g in groups)))
  report=dict(status="MEASURED_ANONYMOUS_WORD_PROJECTION",scope="Exact supplied numeric records and LE/BE host projection only, original C deterministic calculation with anonymous copied-state prefix adapter; no actual random source, security, entropy, system or production.",compiler_sha256=COMPILER_SHA,host_CPU=8,rows=len(rows),input_sha256=sha(data),strict=strict,results=outputs,timed_calls=sum(x["calls"] for z in outputs for g in z["groups"] for x in g["samples"]),timed_generated_bytes=sum(x["generated_bytes"] for z in outputs for g in z["groups"] for x in g["samples"]),every_output_and_poison_checked=True)
  a.report.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
if __name__=="__main__":main()
