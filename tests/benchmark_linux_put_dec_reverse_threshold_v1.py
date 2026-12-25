#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Fixed CPU same-caller cost: original x64 numeric modes 0/1 only."""
import argparse,json,random,statistics,struct,tempfile
from pathlib import Path
from linux_string_native_v1 import ROOT,COMPILER_SHA,sha,run
import linux_put_dec_reverse_values_native_v1 as prior
import linux_priority_arrays_stack_v1 as stack
from linux_put_dec_reverse_threshold_v1 import S,O
def main():
 p=argparse.ArgumentParser();p.add_argument("--compiler",type=Path,required=True);p.add_argument("--report",type=Path,required=True);p.add_argument("--candidate",type=Path,default=ROOT/"src/linux_put_dec_reverse_threshold_v1.hepta")
 a=p.parse_args();assert sha(a.compiler.read_bytes())==COMPILER_SHA;old=prior.SRC.read_bytes();new=a.candidate.read_bytes();assert (sha(old),sha(new))==(prior.S,S)
 rng=random.Random(20261224);values=sorted(set(list(range(100))+[10**i+j for i in range(1,9) for j in range(-4,5) if 0<=10**i+j<=99999999]+[rng.randrange(100000000) for _ in range(2048)]))
 rows=[(v,m) for m in(0,1) for v in values];blob=b"".join(struct.pack("<QQQ",v,m,prior.expect(v,m)[0])+prior.expect(v,m)[1].ljust(16,b"\xa5") for v,m in rows)
 F=Path(__file__).parent/"fixtures/linux_put_dec_reverse_threshold_cost_v1";stack.NAMES={"native_linux_put_dec_reverse_values_v1"}
 with tempfile.TemporaryDirectory() as t:
  d=Path(t);libs={};strict={};(d/"rows.bin").write_bytes(blob);(d/"parts.inc").write_bytes(prior.original())
  for name,s,o in (("old",old,prior.O),("threshold",new,O)):
   obj=prior.native(a.compiler,s);assert sha(obj)==o;(d/(name+".o")).write_bytes(obj);so=prior.link(d,[d/(name+".o")],name+".so");st=stack.analyze(so,1);assert st["engineering_pass"]==1;strict[name]=st;libs[name]=so
  for name,flags in (("C0",["-O0"]),("C2",["-O2"]),("CUB",["-O2","-fsanitize=undefined","-fno-sanitize-recover=all"])):
   so=d/(name+".so");run("cc","-shared","-fPIC","-fno-builtin",*flags,"-I"+str(d),F/"reference.c","-o",so);libs[name]=so
  exe=d/"bench";run("cc","-O2",F/"bench.c","-ldl","-o",exe)
  def sample(name,mode,reps):
   return json.loads(run("taskset","-c","8",exe,libs[name],d/"rows.bin",str(len(rows)),str(mode),str(reps),"reference" if name.startswith("C") else "native_linux_put_dec_reverse_values_v1"))
  outputs=[]
  for mode in(0,1):
   checks={name:sample(name,mode,1) for name in libs};assert len({v["check"] for v in checks.values()})==1
   groups=[]
   for i in range(6):
    order=["old","threshold","C2","C2","threshold","old"] if i%2==0 else ["C2","threshold","old","old","threshold","C2"]
    result=[dict(name=n,**sample(n,mode,32)) for n in order];assert len({v["check"] for v in result})==1
    med={n:statistics.mean(v["ns"] for v in result if v["name"]==n) for n in ("old","threshold","C2")}
    groups.append(dict(samples=result,threshold_over_old=med["threshold"]/med["old"],threshold_over_C=med["threshold"]/med["C2"]))
   outputs.append(dict(mode=mode,checks=checks,groups=groups,median_threshold_over_old=statistics.median(v["threshold_over_old"] for v in groups),median_threshold_over_C=statistics.median(v["threshold_over_C"] for v in groups)))
  report=dict(status="MEASURED_LOCAL_VALUE_COST",scope="Fixed anonymous x64 reverse decimal modes 0/1, original mode2 actual i386 semantics remain in the full receipt; no system formatting or production.",compiler_sha256=COMPILER_SHA,host_CPU=8,rows=len(rows),input_sha256=sha(blob),strict=strict,results=outputs,object_sha256={n:sha(p.read_bytes()) for n,p in libs.items()},timed_calls=sum(v["calls"] for z in outputs for g in z["groups"] for v in g["samples"]),timed_full_output_and_poison_checked=True)
  a.report.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
if __name__=="__main__":main()
