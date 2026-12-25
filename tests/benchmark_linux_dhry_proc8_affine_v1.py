#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Caller-owned anonymous numeric arrays; whole and entry-only costs."""
import argparse,importlib.util,json,random,statistics,struct,tempfile
from pathlib import Path
from linux_string_native_v1 import ROOT,COMPILER_SHA,sha,run
from linux_string_move_native_v1 import native,link
from linux_dhry_proc8_affine_v1 import S,O,OLD_S,OLD_O,replace_once
def main():
 p=argparse.ArgumentParser();p.add_argument("--compiler",type=Path,required=True);p.add_argument("--report",type=Path,required=True);p.add_argument("--candidate",type=Path,default=ROOT/"src/linux_dhry_proc8_affine_v1.hepta");a=p.parse_args();assert sha(a.compiler.read_bytes())==COMPILER_SHA
 base=ROOT/"tests/linux_dhry_supplied_scalar_native_v1.py";assert sha(base.read_bytes())=="05e3626565fac9f320dd74b3d53f398f5d43dd0c6b887f76b4a3501268e5c48f"
 sp=importlib.util.spec_from_file_location("base",base);m=importlib.util.module_from_spec(sp);sp.loader.exec_module(m)
 h,main,orig2=(m.orig(k) for k in m.PINS);decl=h[h.index(b"typedef enum {"):h.index(b"typedef struct record")];body=m.body(orig2,b"void Proc_8(");pre=b"#include <stdint.h>\n#include <stdbool.h>\n"+decl+b"\nstatic int Int_Glob;\n";wrapper=b"\nint ref_proc8(int*a,int*b,int x,int y){Int_Glob=-123;Proc_8(a,(int(*)[50])b,x,y);return Int_Glob;}\n"
 rng=random.Random(20261224);rows=bytearray();strict_count=0
 for x in range(-4,15):
  for j in range(64):
   raw=bytearray(rng.randbytes(10200));y=[m.MIN,m.MAX,-1,0,1][j] if j<5 else rng.randrange(m.MIN,m.MAX+1);loc=x+5;idx=(50+loc*50+loc-1)*4
   if j==0:struct.pack_into("<I",raw,idx,m.MAX)
   if j==1:struct.pack_into("<I",raw,idx,m.MIN&m.MASK)
   out=bytearray(raw)
   for i,v in [(loc,y),(loc+1,y),(loc+30,loc),(50+loc*50+loc,loc),(50+loc*50+loc+1,loc),(50+(loc+20)*50+loc,y)]:struct.pack_into("<I",out,4*i,v&m.MASK)
   old=struct.unpack_from("<I",raw,idx)[0];struct.pack_into("<I",out,idx,(old+1)&m.MASK);valid=old!=m.MAX;strict_count+=valid
   rows+=struct.pack("<iiI",x,y,valid)+raw+out
 assert strict_count==1197 and len(rows)==1216*(12+20400)
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp);(d/"rows").write_bytes(rows);(d/"original.c").write_bytes(pre+body+wrapper);libs={};strict={}
  dec=ROOT/"tests/linux_priority_arrays_stack_v1.py";assert sha(dec.read_bytes())=="5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf";t=dec.read_text();k="        if m[3]=='cmovne':";t=replace_once(t,k,"        if m[3]=='setge':\n            assert raw==bytes.fromhex('0f9dc0') and operand=='%al',('non-qualified setge',raw.hex(),operand)\n"+k);t=replace_once(t,"'setg','setl'","'setg','setge','setl'");patch=d/"stack_narrow.py";patch.write_text(t);assert sha(patch.read_bytes())=="7a8afb87e24916fd7dabba4727f55fea25dfb0c95e4e932e6a3d520f8753edbb"
  sp=importlib.util.spec_from_file_location("stack",patch);s=importlib.util.module_from_spec(sp);sp.loader.exec_module(s);s.NAMES={"native_linux_dhry_proc8_supplied_v1"}
  for name,src,ss,oo in (("old",ROOT/"src/linux_dhry_supplied_proc8_v1.hepta",OLD_S,OLD_O),("affine",a.candidate,S,O)):
   raw=src.read_bytes();assert sha(raw)==ss;obj=native(a.compiler,raw);assert sha(obj)==oo;(d/(name+".o")).write_bytes(obj);so=link(d,[d/(name+".o")],name+".so");st=s.analyze(so,3);assert st["engineering_pass"]==1;strict[name]=st;libs[name]=so
  for name,flags in (("C0",["-O0","-fwrapv"]),("C2",["-O2","-fwrapv"]),("CUB",["-O2","-fsanitize=undefined","-fno-sanitize-recover=all"])):
   so=d/(name+".so");run("cc","-shared","-fPIC","-fno-builtin",*flags,d/"original.c","-o",so);libs[name]=so
  exe=d/"bench";run("cc","-O2",Path(__file__).parent/"fixtures/linux_dhry_proc8_affine_cost_v1/bench.c","-ldl","-o",exe)
  def sample(name,reps):return json.loads(run("taskset","-c","8",exe,libs[name],d/"rows","1216",str(reps),str(int(name.startswith("C"))),str(int(name=="CUB"))))
  checks={n:sample(n,1) for n in libs};assert checks["CUB"]["calls"]==1197 and len({v["checksum"] for k,v in checks.items() if k!="CUB"})==1
  groups=[]
  for i in range(6):
   order=["old","affine","C2","C2","affine","old"] if i%2==0 else ["C2","affine","old","old","affine","C2"]
   samples=[dict(name=n,**sample(n,8)) for n in order];assert len({x["checksum"] for x in samples})==1
   med=lambda n,k:statistics.mean(x[k] for x in samples if x["name"]==n)
   g=dict(samples=samples)
   for k in ("call_ns","whole_ns"):
    g[k+"_affine_over_old"]=med("affine",k)/med("old",k);g[k+"_affine_over_C"]=med("affine",k)/med("C2",k)
   groups.append(g)
  report=dict(status="MEASURED_ORDINARY_AFFINE_ARRAY_COST",scope="Only caller-owned anonymous benchmark numeric arrays. Strict original UB row omission preserved separately; wrap C both O0/O2. No actual system, kernel, allocator, or production.",compiler_sha256=COMPILER_SHA,host_CPU=8,rows=1216,strict_defined_rows=1197,input_sha256=sha(rows),strict=strict,checks=checks,groups=groups,medians={k:statistics.median(g[k] for g in groups) for k in ("call_ns_affine_over_old","call_ns_affine_over_C","whole_ns_affine_over_old","whole_ns_affine_over_C")},timed_calls=sum(x["calls"] for g in groups for x in g["samples"]),every_timed_whole_array_and_poison_checked=True)
  a.report.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
if __name__=="__main__":main()
