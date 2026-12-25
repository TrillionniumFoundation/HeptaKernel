#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact anonymous original scalar corpus, group-specific checked cost."""
import argparse,json,random,statistics,struct,tempfile,importlib.util,sys,subprocess
from pathlib import Path
from linux_string_native_v1 import ROOT,COMPILER_SHA,sha,run
from linux_string_move_native_v1 import native,link
from linux_dhry_func1_packed_v1 import S,O,OLD_S,OLD_O,replace_once
import linux_dhry_supplied_scalar_native_v1 as m
def main():
 p=argparse.ArgumentParser();p.add_argument("--compiler",type=Path,required=True);p.add_argument("--report",type=Path,required=True);p.add_argument("--candidate",type=Path,default=ROOT/"src/linux_dhry_func1_packed_v1.hepta");a=p.parse_args();assert sha(a.compiler.read_bytes())==COMPILER_SHA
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
  for name,src,s,o in (("old",ROOT/"src/linux_dhry_supplied_scalar_v1.hepta",OLD_S,OLD_O),("packed",a.candidate,S,O)):
   raw=src.read_bytes();assert sha(raw)==s;obj=native(a.compiler,raw);assert sha(obj)==o;(d/(name+".o")).write_bytes(obj);so=link(d,[d/(name+".o")],name+".so");v=st.analyze(so,4);assert v["engineering_pass"]==4;strict[name]=v;libs[name]=so
  for name,flags in (("C0",["-O0","-fwrapv"]),("C2",["-O2","-fwrapv"]),("CU",["-O2","-fwrapv","-funsigned-char"]),("CUB",["-O2","-fsanitize=undefined","-fno-sanitize-recover=all"])):
   so=d/(name+".so");run("cc","-shared","-fPIC","-fno-builtin",*flags,d/"original.c","-o",so);libs[name]=so
  # Exact full semantic controls run and compare before any timing.
  baseline=ROOT/"validation/native-linux-dhry-func1-packed-v1-20261225/a.json"
  checked=d/"semantic.json";run(sys.executable,ROOT/"tests/linux_dhry_func1_packed_v1.py","--compiler",a.compiler,"--report",checked);assert sha(checked.read_bytes())=="1b32030487a5022fb8bde240299beb021799d850258afbdbb7b9b340585b73ba" and checked.read_bytes()==baseline.read_bytes()
  exe=d/"bench";run("cc","-O2",Path(__file__).parent/"fixtures/linux_dhry_func1_packed_cost_v1/bench.c","-ldl","-o",exe)
  names=["old","packed","C0","C2","CU","CUB"]
  x=subprocess.run(["taskset","-c","8",str(exe),*[str(libs[n]) for n in names]],input=data,capture_output=True,check=True)
  lines=[json.loads(v) for v in x.stdout.splitlines()]
  outputs=[]
  for g in range(4):
   checks=[v for v in lines if v["group"]==g and v["kind"]=="check"]
   assert len(checks)==6 and len({v["checksum"] for v in checks if v["name"]!="CUB"})==1
   assert {v["calls"] for v in checks if v["name"]=="CUB"}=={sum(1 for *_,ok in cases[g] if ok)}
   pairs=[]
   for pair in range(6):
    samples=[v for v in lines if v["group"]==g and v["kind"]=="timed" and v["pair"]==pair]
    assert len(samples)==6 and len({v["checksum"] for v in samples})==1
    assert [v["name"] for v in samples]==(["old","packed","C2","C2","packed","old"] if pair%2==0 else ["C2","packed","old","old","packed","C2"])
    med={n:statistics.mean(v["ns"] for v in samples if v["name"]==n) for n in ("old","packed","C2")}
    pairs.append(dict(samples=samples,packed_over_old=med["packed"]/med["old"],packed_over_C=med["packed"]/med["C2"]))
   outputs.append(dict(group=g,checks=checks,groups=pairs,median_packed_over_old=statistics.median(v["packed_over_old"] for v in pairs),median_packed_over_C=statistics.median(v["packed_over_C"] for v in pairs)))
  report=dict(status="MEASURED_ANONYMOUS_FUNC1_PACKED",scope="Exact original anonymous supplied scalar values, C defined domains and same-process matched timing; no actual process data, global/system state, device or production.",compiler_sha256=COMPILER_SHA,host_CPU=8,same_process_all_samples=True,rows=75220,input_sha256=sha(data),strict=strict,complete_semantic_first_sha256=sha(checked.read_bytes()),results=outputs,timed_calls=sum(v["calls"] for v in lines if v["kind"]=="timed"),prepost_calls=sum(v["prepost_calls"] for v in lines if v["kind"]=="timed"),all_results_checked=True)
  a.report.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
if __name__=="__main__":main()
