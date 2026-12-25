#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
import argparse,importlib.util,json,random,statistics,struct,tempfile
from pathlib import Path
from linux_string_native_v1 import ROOT,COMPILER_SHA,sha,run
from linux_string_move_native_v1 import native,link
from linux_dhry_proc245_fold_v1 import S,O,OLD_S,OLD_O,replace_once
def main():
 p=argparse.ArgumentParser();p.add_argument("--compiler",type=Path,required=True);p.add_argument("--report",type=Path,required=True);p.add_argument("--candidate",type=Path,default=ROOT/"src/linux_dhry_proc245_fold_v1.hepta");a=p.parse_args();assert sha(a.compiler.read_bytes())==COMPILER_SHA
 base=ROOT/"tests/linux_dhry_supplied_scalar_native_v1.py";assert sha(base.read_bytes())=="05e3626565fac9f320dd74b3d53f398f5d43dd0c6b887f76b4a3501268e5c48f";sp=importlib.util.spec_from_file_location("base",base);m=importlib.util.module_from_spec(sp);sp.loader.exec_module(m)
 h,orig1,orig2=(m.orig(k) for k in m.PINS);decl=h[h.index(b"typedef enum {"):h.index(b"typedef struct record")];body=b"\n".join(m.body(orig1,x) for x in (b"static void Proc_2(",b"static void Proc_4(",b"static void Proc_5("))
 pre=b"#include <stdint.h>\n#include <stdbool.h>\n"+decl+b"\nstatic int Int_Glob;static char Ch_1_Glob,Ch_2_Glob;static Boolean Bool_Glob;\n"
 wrapper=b"""
uint64_t ref_proc2(int r,int g,unsigned ch){Ch_1_Glob=(char)ch;Int_Glob=g;Proc_2(&r);return (uint32_t)r;}
uint64_t ref_proc4(unsigned ch,uint32_t prior){Ch_1_Glob=(char)ch;Bool_Glob=(int)prior;Ch_2_Glob=0;Proc_4();return (uint64_t)(unsigned char)Ch_2_Glob<<32|(uint32_t)Bool_Glob;}
uint64_t ref_proc5(unsigned ch,uint32_t prior){Ch_1_Glob=(char)ch;Bool_Glob=(int)prior;Proc_5();return (uint64_t)(unsigned char)Ch_1_Glob<<32|(uint32_t)Bool_Glob;}
"""
 rng=random.Random(20261224);edge=[m.MIN,m.MIN+1,-10,-1,0,1,5,10,m.MAX-10,m.MAX-9,m.MAX-1,m.MAX]
 rows2=[(r,g) for r in edge for g in edge]+[(rng.randrange(m.MIN,m.MAX+1),rng.randrange(m.MIN,m.MAX+1)) for _ in range(8192)]+[(1,6)]
 rows4=[(ch,p) for ch in range(256) for p in (0,1,2,3,m.MASK,m.MAX,1<<31)]+[(rng.randrange(256),rng.getrandbits(32)) for _ in range(4096)]
 rows5=[(i,rng.getrandbits(32)) for i in range(256)]
 data=bytearray()
 for grp,rows in enumerate((rows2,rows4,rows5)):
  for x,y in rows:
   if grp==0:want=(x+9-y)&m.MASK;valid=m.MIN<=x+10<=m.MAX and m.MIN<=x+9<=m.MAX and m.MIN<=x+9-y<=m.MAX
   elif grp==1:want=(66<<32)|(y|int(x==65));valid=True
   else:want=65<<32;valid=True
   data+=struct.pack("<qqQQQ",x,y,want,grp,valid)
 assert len(data)==14481*40
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp);(d/"rows").write_bytes(data);(d/"original.c").write_bytes(pre+body+wrapper);libs={};strict={}
  dec=ROOT/"tests/linux_priority_arrays_stack_v1.py";assert sha(dec.read_bytes())=="5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf";t=dec.read_text();k="        if m[3]=='cmovne':";t=replace_once(t,k,"        if m[3]=='setge':\n            assert raw==bytes.fromhex('0f9dc0') and operand=='%al',('non-qualified setge',raw.hex(),operand)\n"+k);t=replace_once(t,"'setg','setl'","'setg','setge','setl'");patch=d/"stack.py";patch.write_text(t);assert sha(patch.read_bytes())=="7a8afb87e24916fd7dabba4727f55fea25dfb0c95e4e932e6a3d520f8753edbb"
  sp=importlib.util.spec_from_file_location("stack",patch);st=importlib.util.module_from_spec(sp);sp.loader.exec_module(st);st.NAMES={"native_linux_dhry_"+k+"_supplied_v1" for k in ("proc2","proc4","proc5")}
  for name,src,s,o in (("old",ROOT/"src/linux_dhry_supplied_proc245_v1.hepta",OLD_S,OLD_O),("fold",a.candidate,S,O)):
   raw=src.read_bytes();assert sha(raw)==s;obj=native(a.compiler,raw);assert sha(obj)==o;(d/(name+".o")).write_bytes(obj);so=link(d,[d/(name+".o")],name+".so");s=st.analyze(so,3);assert s["engineering_pass"]==3;strict[name]=s;libs[name]=so
  for name,flags in (("C0",["-O0","-fwrapv"]),("C2",["-O2","-fwrapv"]),("CU",["-O2","-fwrapv","-funsigned-char"]),("CUB",["-O2","-fsanitize=undefined","-fno-sanitize-recover=all"])):
   so=d/(name+".so");run("cc","-shared","-fPIC","-fno-builtin",*flags,d/"original.c","-o",so);libs[name]=so
  exe=d/"bench";run("cc","-O2",Path(__file__).parent/"fixtures/linux_dhry_proc245_fold_cost_v1/bench.c","-ldl","-o",exe)
  def sample(name,g,reps):return json.loads(run("taskset","-c","8",exe,libs[name],d/"rows","14481",str(g),str(reps),str(int(name.startswith("C"))),str(int(name=="CUB"))))
  outputs=[]
  for grp in range(3):
   checks={n:sample(n,grp,1) for n in libs};assert len({v["checksum"] for n,v in checks.items() if n!="CUB"})==1;groups=[]
   for i in range(6):
    order=["old","fold","C2","C2","fold","old"] if i%2==0 else ["C2","fold","old","old","fold","C2"]
    samples=[dict(name=n,**sample(n,grp,32 if grp<2 else 256)) for n in order];assert len({x["checksum"] for x in samples})==1
    med={n:statistics.mean(x["ns"] for x in samples if x["name"]==n) for n in set(order)}
    groups.append(dict(samples=samples,fold_over_old=med["fold"]/med["old"],fold_over_C=med["fold"]/med["C2"]))
   outputs.append(dict(group=grp,checks=checks,groups=groups,median_fold_over_old=statistics.median(g["fold_over_old"] for g in groups),median_fold_over_C=statistics.median(g["fold_over_C"] for g in groups)))
  report=dict(status="MEASURED_ANONYMOUS_SCALAR_FOLD",scope="Original fixed anonymous scalar wrap values; C strict defined original domain only; unchanged Proc4/5 control strata; no actual system state, allocator, or production.",compiler_sha256=COMPILER_SHA,host_CPU=8,rows=14481,input_sha256=sha(data),strict=strict,results=outputs,timed_calls=sum(x["calls"] for p in outputs for g in p["groups"] for x in g["samples"]),all_results_checked=True)
  a.report.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
if __name__=="__main__":main()
