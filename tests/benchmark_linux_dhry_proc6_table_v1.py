#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact anonymous original scalar corpus, group-specific checked cost."""
import argparse,json,random,statistics,struct,tempfile,importlib.util
from pathlib import Path
from linux_string_native_v1 import ROOT,COMPILER_SHA,sha,run
from linux_string_move_native_v1 import native,link
from linux_dhry_proc6_table_v1 import S,O,OLD_S,OLD_O,replace_once
import linux_dhry_supplied_scalar_native_v1 as m
def main():
 p=argparse.ArgumentParser();p.add_argument("--compiler",type=Path,required=True);p.add_argument("--report",type=Path,required=True);p.add_argument("--candidate",type=Path,default=ROOT/"src/linux_dhry_proc6_table_v1.hepta");p.add_argument("--prefiltered",action="store_true");a=p.parse_args();assert sha(a.compiler.read_bytes())==COMPILER_SHA
 h,main,orig2=(m.orig(k) for k in m.PINS);decl=h[h.index(b"typedef enum {"):h.index(b"typedef struct record")];markers=[b"static Boolean Func_3(",b"void Proc_6(",b"void Proc_7(",b"Enumeration Func_1("];raw=b"\n".join(m.body(orig2,x) for x in markers)
 pre=b"#include <stdint.h>\n#include <stdbool.h>\n"+decl+b"\nstatic int Int_Glob;static char Ch_1_Glob;\n"
 wrapper=b"""
uint64_t ref_func3(unsigned e){return Func_3((Enumeration)e);}
uint64_t ref_proc6(unsigned e,int g){Enumeration out;Int_Glob=g;Proc_6((Enumeration)e,&out);return out;}
uint64_t ref_proc7(int a,int b){int out;Proc_7(a,b,&out);return (uint32_t)out;}
uint64_t ref_func1(unsigned a,unsigned b,unsigned prior){Ch_1_Glob=(char)prior;Enumeration e=Func_1((char)a,(char)b);return (uint64_t)(unsigned char)Ch_1_Glob<<32|(unsigned)e;}
"""
 rng=random.Random(20261224);cases=[[] for _ in range(4)];edge=[m.MIN,m.MIN+1,-101,-1,0,1,99,100,101,m.MAX-2,m.MAX-1,m.MAX]
 for e in range(5):
  cases[0].append((e,0,0,int(e==2),True))
  for g in edge+[rng.randrange(m.MIN,m.MAX+1) for _ in range(256)]:cases[1].append((e,g,0,[0,0 if g>100 else 3,1,3,2][e],True))
 for x,y in [(x,y) for x in edge for y in edge]+[(rng.randrange(m.MIN,m.MAX+1),rng.randrange(m.MIN,m.MAX+1)) for _ in range(8192)]+[(2,3),(10,5),(6,10)]:cases[2].append((x,y,0,(x+2+y)&m.MASK,m.MIN<=x+2<=m.MAX and m.MIN<=x+2+y<=m.MAX))
 for x in range(256):
  for y in range(256):
   p=(x*29+y*17)%256;cases[3].append((x,y,p,int(x==y)|((x if x==y else p)<<32),True))
 data=b"".join(struct.pack("<qqqQQQ",x,y,z,w,g,defined) for g,rows in enumerate(cases) for x,y,z,w,defined in rows);assert len(data)==75220*48
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp);(d/"rows").write_bytes(data);(d/"original.c").write_bytes(pre+raw+wrapper);libs={};strict={}
  dec=ROOT/"tests/linux_priority_arrays_stack_v1.py";assert sha(dec.read_bytes())=="5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf";t=dec.read_text();k="        if m[3]=='cmovne':";t=replace_once(t,k,"        if m[3]=='setge':\n            assert raw==bytes.fromhex('0f9dc0') and operand=='%al',('non-qualified setge',raw.hex(),operand)\n"+k);t=replace_once(t,"'setg','setl'","'setg','setge','setl'");patch=d/"stack.py";patch.write_text(t);assert sha(patch.read_bytes())=="7a8afb87e24916fd7dabba4727f55fea25dfb0c95e4e932e6a3d520f8753edbb"
  sp=importlib.util.spec_from_file_location("stack",patch);st=importlib.util.module_from_spec(sp);sp.loader.exec_module(st);st.NAMES={"native_linux_dhry_"+k+"_supplied_v1" for k in ("func3","proc6","proc7","func1")}
  for name,src,s,o in (("old",ROOT/"src/linux_dhry_supplied_scalar_v1.hepta",OLD_S,OLD_O),("table",a.candidate,S,O)):
   raw=src.read_bytes();assert sha(raw)==s;obj=native(a.compiler,raw);assert sha(obj)==o;(d/(name+".o")).write_bytes(obj);so=link(d,[d/(name+".o")],name+".so");v=st.analyze(so,4);assert v["engineering_pass"]==4;strict[name]=v;libs[name]=so
  for name,flags in (("C0",["-O0","-fwrapv"]),("C2",["-O2","-fwrapv"]),("CU",["-O2","-fwrapv","-funsigned-char"]),("CUB",["-O2","-fsanitize=undefined","-fno-sanitize-recover=all"])):
   so=d/(name+".so");run("cc","-shared","-fPIC","-fno-builtin",*flags,d/"original.c","-o",so);libs[name]=so
  exe=d/"bench";run("cc","-O2",Path(__file__).parent/"fixtures/linux_dhry_proc6_table_cost_v1"/("bench_prefiltered.c" if a.prefiltered else "bench.c"),"-ldl","-o",exe)
  def sample(name,g,reps):return json.loads(run("taskset","-c","8",exe,libs[name],d/"rows","75220",str(g),str(reps),str(int(name.startswith("C"))),str(int(name=="CUB"))))
  # Group 0 has only five rows, so 128 repetitions; group 1 primary 128;
  # control strata group 2 16 and group 3 4 to limit time.
  outputs=[]
  for grp,reps in enumerate((8192 if a.prefiltered else 128,128,16,4)):
   checks={n:sample(n,grp,1) for n in libs};assert len({v["checksum"] for n,v in checks.items() if n!="CUB"})==1;groups=[]
   assert checks["CUB"]["calls"]==sum(1 for *_,v in cases[grp] if v)
   for i in range(6):
    order=["old","table","C2","C2","table","old"] if i%2==0 else ["C2","table","old","old","table","C2"]
    samples=[dict(name=n,**sample(n,grp,reps)) for n in order];assert len({x["checksum"] for x in samples})==1
    med={n:statistics.mean(x["ns"] for x in samples if x["name"]==n) for n in set(order)}
    groups.append(dict(samples=samples,table_over_old=med["table"]/med["old"],table_over_C=med["table"]/med["C2"]))
   outputs.append(dict(group=grp,checks=checks,groups=groups,median_table_over_old=statistics.median(g["table_over_old"] for g in groups),median_table_over_C=statistics.median(g["table_over_C"] for g in groups)))
  report=dict(status="MEASURED_ANONYMOUS_ENUM_TABLE",scope="Exact original supplied anonymous scalar values and defined C scope; unchanged other three groups are cost controls. No actual global/system state or production.",compiler_sha256=COMPILER_SHA,host_CPU=8,prefiltered=a.prefiltered,rows=75220,input_sha256=sha(data),strict=strict,results=outputs,timed_calls=sum(x["calls"] for p in outputs for g in p["groups"] for x in g["samples"]),all_results_checked=True)
  a.report.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
if __name__=="__main__":main()
