#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Same fixed-CPU anonymous literal cost with defined C domain only."""
import argparse,itertools,json,random,statistics,struct,tempfile
from pathlib import Path
from linux_string_native_v1 import ROOT,COMPILER_SHA,sha,run
from linux_string_move_native_v1 import native,link
import linux_strprefix_stack_alt_v1 as alt
import linux_strprefix_values_native_v1 as prior
import linux_priority_arrays_stack_v1 as stack
from linux_strprefix_chunk4_v1 import S,O
def main():
 p=argparse.ArgumentParser();p.add_argument("--compiler",type=Path,required=True);p.add_argument("--report",type=Path,required=True);p.add_argument("--candidate",type=Path,default=ROOT/"src/linux_strprefix_chunk4_v1.hepta");a=p.parse_args()
 assert sha(a.compiler.read_bytes())==COMPILER_SHA
 rng=random.Random(20261224);rows=[];small=[bytes(p) for n in range(4) for p in itertools.product((1,97,98,128,255),repeat=n)]
 for i in range(8192):
  t=small[i%len(small)];p0=small[rng.randrange(len(small))]
  if i%2:t+=b"\0"+b"after"
  if i%3:p0+=b"\0"+b"tail"
  rows.append((t,p0))
 for n in (0,1,2,31,32,255,256,4095,4096,65534,65535):
  p0=b"a"*n+b"\0";rows.extend(((b"a"*n,p0),(b"a"*n+b"\0",p0),(b"a"*max(n-1,0),p0),(b"a"*max(n-1,0)+b"\0",p0),(b"z"+b"a"*max(n-1,0),p0)))
 rows.extend(((b"",b"\0"),(b"",b"a\0"),(b"a",b"ab\0"),(b"\0",b"ab\0"),(b"b",b"ab\0"),(b"a"*65536+b"\0",b"\0"),(b"\0",b"a"*65536+b"\0")))
 data=b"".join(struct.pack("<QQQQ",len(t),len(p0),*prior.model(t,p0))+t+p0 for t,p0 in rows);assert len(rows)==8254
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp);(d/"rows").write_bytes(data);libs={};strict={};stack.NAMES={"native_linux_str_has_prefix_v1","native_linux_strstarts_v1"}
  for name,src,s,o in (("old",alt.SRC,alt.S,alt.O),("chunk",a.candidate,S,O)):
   raw=src.read_bytes();assert sha(raw)==s;obj=native(a.compiler,raw);assert sha(obj)==o;(d/(name+".o")).write_bytes(obj);so=link(d,[d/(name+".o")],name+".so");st=stack.analyze(so,3);assert st["engineering_pass"]==2;strict[name]=st;libs[name]=so
  c=d/"c";c.mkdir();refs,tu,defs=prior.cbuild(c)
  for i in range(3):libs["C"+str(i)]=c/("c"+str(i)+".so")
  exe=d/"bench";run("cc","-O2",Path(__file__).parent/"fixtures/linux_strprefix_chunk4_cost_v1/bench.c","-ldl","-o",exe)
  def sample(n,g,reps):
   return json.loads(run("taskset","-c","8",exe,libs[n],d/"rows",str(len(rows)),str(g),str(reps),str(int(n.startswith("C")))))
  outputs=[]
  for grp in (0,1,2):
   names=["old","chunk"] if grp==2 else list(libs)
   checks={n:sample(n,grp,1) for n in names};assert len({x["checksum"] for x in checks.values()})==1
   groups=[]
   for i in range(6):
    if grp==2:order=["old","chunk","chunk","old"] if i%2==0 else ["chunk","old","old","chunk"]
    else:order=["old","chunk","C1","C1","chunk","old"] if i%2==0 else ["C1","chunk","old","old","chunk","C1"]
    result=[dict(name=n,**sample(n,grp,4 if grp==1 else 32)) for n in order];assert len({v["checksum"] for v in result})==1
    med={n:statistics.mean(v["ns"] for v in result if v["name"]==n) for n in set(order)}
    group=dict(samples=result,chunk_over_old=med["chunk"]/med["old"])
    if grp!=2:group["chunk_over_C"]=med["chunk"]/med["C1"]
    groups.append(group)
   output=dict(group=grp,checks=checks,groups=groups,median_chunk_over_old=statistics.median(v["chunk_over_old"] for v in groups))
   if grp!=2:output["median_chunk_over_C"]=statistics.median(v["chunk_over_C"] for v in groups)
   outputs.append(output)
  report=dict(status="MEASURED_ORDINARY_LITERAL_PREFIX",scope="Anonymous original literal rows, short defined and long defined C comparison; rejected views old/new HIA separately. No real paths, commands, filters or policy.",compiler_sha256=COMPILER_SHA,host_CPU=8,rows=len(rows),rows_sha256=sha(data),original_C_source_sha256=tu,strict=strict,results=outputs,timed_calls=sum(x["checked_calls"] for o in outputs for g in o["groups"] for x in g["samples"]),timed_all_results_checked=True)
  a.report.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
if __name__=="__main__":main()
