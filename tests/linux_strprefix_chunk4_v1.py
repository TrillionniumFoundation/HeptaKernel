#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Strict-first exact original anonymous prefix literal replay; no path use."""
import argparse,contextlib,io,json,re,sys,tempfile,subprocess,hashlib,struct
from pathlib import Path
from linux_string_native_v1 import ROOT,COMPILER_SHA,sha,run,Guard,INVALID,elf_sections
from linux_string_move_native_v1 import native
from linux_ordinary_graph_builder_v3 import build_graph
import linux_priority_arrays_stack_v1 as stack
import linux_strprefix_stack_alt_v1 as alt
import linux_strprefix_values_native_v1 as prior
S="bfbe6af102072fd9b99daa88d4ac46e450181482a765b0a98de940d9cee48f1e"
O="00228848d65c1b1dbf24369ad9eb6ae7223fd92b77f465ae3e9fdb40048968f3"
BASE="969be0fa99166ef18c60eb7f44ec76c98c8977e3ca6a1a5f59e82b860be45e56"
def main():
 p=argparse.ArgumentParser()
 for n in ("compiler","linux","report"):p.add_argument("--"+n,type=Path,required=True)
 p.add_argument("--candidate",type=Path,default=ROOT/"src/linux_strprefix_chunk4_v1.hepta")
 a=p.parse_args();assert sha(a.compiler.read_bytes())==COMPILER_SHA
 raw=a.candidate.read_bytes();old=alt.SRC.read_bytes();assert sha(raw)==S and sha(old)==alt.S and raw.split(b"block inspect(")[1]==old.split(b"block inspect(")[1]
 base=(ROOT/"validation/native-linux-strprefix-stack-alt-v1-20261224/report.json").read_bytes();assert sha(base)==BASE;before=json.loads(base)
 stack.NAMES={"native_linux_str_has_prefix_v1","native_linux_strstarts_v1"}
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp);objects=[native(a.compiler,x) for x in (old,raw)];assert [sha(v) for v in objects]==[alt.O,O]
  assert elf_sections(objects[0])[".hia.abi"][1]==elf_sections(objects[1])[".hia.abi"][1]
  rows=[dict(module=m,source=b,source_sha256=sha(b),object_sha256=sha(o)) for m,b,o in zip((alt.SRC.stem,a.candidate.stem),(old,raw),objects)]
  def graph(comp,q,row,mutation=None):
   fs,g=build_graph(comp,[row],q,2,0,None if mutation is None else {row["module"]:mutation});st=stack.analyze(q/"ordinary-lib.so",3);assert st["engineering_pass"]==2
   return (fs["native_linux_str_has_prefix_v1"],fs["native_linux_strstarts_v1"]),g,st
  pre=[]
  for r in rows:
   q=d/r["module"];q.mkdir();f,g,s=graph(a.compiler,q,r);pre.append(dict(module=r["module"],graph=g,strict=s))
  assert pre[0]["strict"]==before["static_stack"]
  actual=[]
  def hbuild(comp,q,wrong=False):
   needle=b"select(rb,one,len)";assert raw.count(needle)==1
   f,g,s=graph(comp,q,rows[1],raw.replace(needle,b"select(rb,len,one)") if wrong else None);actual.append(dict(wrong=wrong,graph=g,strict_before_entry=s));return *f,g
  prior.hbuild=hbuild;prior.S=S;prior.O=O
  out=d/"replay.json";sys.argv=[sys.argv[0],"--compiler",str(a.compiler),"--linux",str(a.linux),"--report",str(out)]
  with contextlib.redirect_stdout(io.StringIO()):prior.main()
  r=json.loads(out.read_bytes())
  for k in ("valid_rows","native_valid_calls","original_C_comparisons","native_invalid_view_rows","empty_prefix_rows","text_shorter_than_prefix_defined_early_rows","result_stream_sha256","original_C_string_bodies_sha256","original_C_TU_sha256"):assert r[k]==before[k],k
  exe=d/"guard";run("cc","-std=gnu11","-O2","-pthread",alt.HOST,"-ldl","-o",exe);lib=d/rows[1]["module"]/"ordinary-lib.so";guards=[]
  for i in range(6):
   proc=subprocess.run(["sh","-c",'ulimit -c 0;exec "$@"',"guard",str(exe),str(lib),str(i)],capture_output=True,timeout=10,check=True);g=json.loads(proc.stdout);assert g==before["new_actual_guard"][i];guards.append(g)
  # Exact first-NUL lane and insufficient-view cases; no C outside its defined domain.
  f,g,s=graph(a.compiler,d/rows[1]["module"],rows[1]);h=hashlib.sha256();extra=0
  for n in range(0,65):
   for t,prefix in ((b"a"*n,b"a"*n+b"\0"+b"xyz"),(b"z",b"a"*n+b"\0"),(b"z",b"a"*(n+1)),(b"a"*max(0,n-1),b"a"*n+b"\0")):
    x=Guard(t,True);y=Guard(prefix,False);want=prior.model(t,prefix)
    try:
     got=tuple(v(x.pointer if t else x.base,len(t),y.pointer,len(prefix)) for v in f);assert got==want;h.update(struct.pack("<QQQQ",len(t),len(prefix),*got)+t+prefix);extra+=1
    finally:x.close();y.close()
  # Independent wrong lane comparator remains strictly bounded and must differ.
  wrong=raw.replace(b"stop1:bool = compare.eq(ch1,z1)",b"stop1:bool = compare.ne(ch1,z1)");assert wrong!=raw
  q=d/"wrong_lane";q.mkdir();wf,wg,ws=graph(a.compiler,q,rows[1],wrong);x=Guard(b"abc",True);y=Guard(b"abc\0",False)
  try:
   got=tuple(v(x.pointer,3,y.pointer,4) for v in wf);assert got==(1,1) and prior.model(x.data,y.data)==(3,1)
  finally:x.close();y.close()
  report=dict(status="PASS_ORDINARY_LITERAL_PREFIX_CHUNK4",prior_receipt_sha256=BASE,compiler_sha256=COMPILER_SHA,exact_original_tail_and_compare_source=True,first_phase_invariant="0 <= index <= prefix view; full four lanes only if remaining>=4; sequential reads, return to compare on first NUL; short tail unchanged",preflight=pre,real_original_replay=r,actual_strict_before_entry=actual,guard=guards,extra_rows=extra,extra_stream=h.hexdigest(),wrong_lane=dict(actual=got,expected=(3,1),graph=wg,strict=ws),scope="Anonymous literal prefix supplied views only; no actual path, shell, filter, strategy, permission, system or production.",full_linux="HOLD")
  a.report.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
if __name__=="__main__":main()
