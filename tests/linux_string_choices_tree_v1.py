#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Strict first; exact whole original 23 anonymous literal choices."""
import argparse,contextlib,io,json,re,sys,tempfile
from pathlib import Path
from linux_string_native_v1 import ROOT,COMPILER_SHA,sha,elf_sections
from linux_string_move_native_v1 import native
from linux_ordinary_graph_builder_v3 import build_graph
import linux_priority_arrays_stack_v1 as stack
import linux_string_choices_literal_native_v1 as prior
S="304d098a0986218ca24b1063f5997f78d424b10927eb0ce8dc732c6c7e3c6583"
O="2627e1b0e6c32359867e2393fd5e4ae47fb4f450df57cc5823c81359e04b7d66"
BASE="d555a4d002e6259addc97e74f2e724c99b15ce31fce67d69432bb6be1dfb31fd"
def main():
 p=argparse.ArgumentParser();p.add_argument("--compiler",type=Path,required=True);p.add_argument("--report",type=Path,required=True);p.add_argument("--candidate",type=Path,default=ROOT/"src/linux_string_choices_tree_v1.hepta");a=p.parse_args()
 assert sha(a.compiler.read_bytes())==COMPILER_SHA
 raw=a.candidate.read_bytes();old=prior.SRC.read_bytes();assert sha(raw)==S and sha(old)==prior.S
 assert raw.split(b"  jump node_0_11(idx,actual)")[0]==old.split(b"  jump select0(idx,actual)")[0]
 values=lambda x:set(re.findall(rb"block value\d+\(.*?\n  ret\(chosen\d+\)\n",x,re.S))
 assert len(values(raw))==11 and values(raw)==values(old)
 b=(ROOT/"validation/native-linux-string-choices-literal-v1-20261224/report.json").read_bytes();assert sha(b)==BASE;before=json.loads(b)
 # Follow actual tree block edges over the full original index domain.
 nodes={}
 for m in re.finditer(rb"block (node_\d+_\d+)\([^\n]+\n[^\n]+\{\"value\":(\d+)\}\n[^\n]+\n  branch \w+ (\w+)\([^)]*\) (\w+)\([^)]*\)",raw):
  nodes[m[1].decode()]=(int(m[2]),m[3].decode(),m[4].decode())
 assert len(nodes)==10;proof=[]
 for idx in range(11):
  node="node_0_11";depth=0
  while node in nodes:
   k,lo,hi=nodes[node];node=lo if idx<k else hi;depth+=1
  assert node==f"value{idx}" and depth in(3,4);proof.append(dict(idx=idx,leaf=node,depth=depth))
 stack.NAMES={"native_linux_string_choices_literal_v1"}
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp);objects=[native(a.compiler,x) for x in (old,raw)];assert [sha(x) for x in objects]==[prior.O,O] and elf_sections(objects[0])[".hia.abi"][1]==elf_sections(objects[1])[".hia.abi"][1]
  rows=[dict(module=m,source=b,source_sha256=sha(b),object_sha256=sha(o)) for m,b,o in zip((prior.SRC.stem,a.candidate.stem),(old,raw),objects)]
  def graph(comp,q,row,wrong=False):
   needle=b"  actual:bool = compare.ne(truth,inverse)";assert row["source"].count(needle)==1
   fs,g=build_graph(comp,[row],q,1,0,{row["module"]:row["source"].replace(needle,b"  actual:bool = compare.eq(truth,inverse)")} if wrong else None);st=stack.analyze(q/"ordinary-lib.so",3);assert st["engineering_pass"]==1
   return fs["native_linux_string_choices_literal_v1"],g,st
  records=[]
  for row in rows:
   q=d/row["module"];q.mkdir();_,g,st=graph(a.compiler,q,row);records.append(dict(module=row["module"],graph=g,strict=st))
  assert records[0]["strict"]==before["static_stack"]
  actual=[]
  def hbuild(comp,q,mutant=False):
   f,g,s=graph(comp,q,rows[1],mutant);actual.append(dict(mutant=mutant,graph=g,strict_before_entry=s));return f,g
  prior.hbuild=hbuild
  out=d/"replay.json";sys.argv=[sys.argv[0],"--compiler",str(a.compiler),"--report",str(out)]
  with contextlib.redirect_stdout(io.StringIO()):prior.main()
  r=json.loads(out.read_bytes());r["source_sha256"]=S;r["object_sha256"]=O
  for k in ("original_form_names","original_C_TU_sha256","actual_original_C_calls","valid_native_output_calls","short_native_no_write","invalid_adapter_no_write","result_stream_sha256","actual_guard","guard_source_sha256"):assert r[k]==before[k],k
  assert len(actual)==2 and r["static_stack"]==records[1]["strict"]
  result=dict(status="PASS_ORDINARY_LITERAL_CHOICES_TREE",prior_receipt_sha256=BASE,exact_original_checks_and_write_suffix=True,all_original_label_bodies_unchanged=True,index_tree_proof=proof,preflight=records,actual_strict_before_entry=actual,original_replay=r,scope="Only anonymous fixed numeric selector and label literal output; no real state, permission, device, logging, system or production.",full_linux="HOLD")
  a.report.write_text(json.dumps(result,indent=2,sort_keys=True)+"\n")
if __name__=="__main__":main()
