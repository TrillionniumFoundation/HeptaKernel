#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact original bcmp small graph; strict before all ordinary calls."""
import argparse, hashlib, json, pathlib, re, struct, subprocess, tempfile
from linux_string_native_v1 import ROOT,sha,run,COMPILER_SHA,MASK,CAP,INVALID,Guard,elf_sections
from linux_string_move_native_v1 import check_bcmp,build_c
from linux_ordinary_graph_builder_v3 import build_graph
import linux_priority_arrays_stack_v1 as stack
P=pathlib.Path
ROWS=(
("linux_bcmp_v1","25a72236b0b8941b8ea1057312f604d8d945da1475b94d42dd477492b0618dba","dd10096487cd1b721ab75375c0d2689d2163f58b43078cc1b3c98fc619a7c454"),
("linux_string_v1","eb4d0e706dddd01a7acbc8cb7f753989cede8e7735c7c46b1f23f0e2ae1ab46a","a3df54e0ae7ed51d9c0f561782ff160880d8898cd936fbe44cfb86a6efd31827"),
("linux_memcmp_sequential4_v1","da6854ad9cbc55bc0ab7e0943dbd83d9fadf1c08a7eb27e47d15e7deb2fd02ea","6f05d6f16607a63b00bde5b5cd3677544918f9e5f9dbe02bd04a0f6482660d7a"))
PRIOR="dc771168253101bff891c73cccb67f843d93da51c51c6f238fa35cd38865ab00"
def main():
 ap=argparse.ArgumentParser();ap.add_argument("--compiler",type=P,required=True);ap.add_argument("--report",type=P,required=True);ap.add_argument("--candidate",type=P,default=ROOT/"src/linux_memcmp_sequential4_v1.hepta");args=ap.parse_args()
 assert sha(args.compiler.read_bytes())==COMPILER_SHA
 raw=(ROOT/"validation/native-linux-string-v1-20261224/report-move.json").read_bytes();assert sha(raw)==PRIOR;prior=json.loads(raw)
 rr=[]
 for name,s,o in ROWS:
  src=(args.candidate if name==ROWS[2][0] else ROOT/"src"/(name+".hepta")).read_bytes();assert sha(src)==s;rr.append(dict(module=name,source=src,source_sha256=s,object_sha256=o))
 stack.NAMES={n for r in rr for n in re.search(rb'^exports\((.*?)\)',r['source'],re.M)[1].decode().split(',')}
 with tempfile.TemporaryDirectory() as tmp:
  d=P(tmp);results=[];calls=[]
  for i in (1,2):
   for rev in (False,True):
    q=d/str(i)/str(rev);q.mkdir(parents=True);rows=[rr[0],rr[i]][::(-1 if rev else 1)]
    fs,g=build_graph(args.compiler,rows,q,5,1);st=stack.analyze(q/"ordinary-lib.so",6);assert st["engineering_pass"]==5
    result=dict(provider=ROWS[i][0],order="reverse" if rev else "forward",graph=g,strict=st)
    results.append(result);calls.append((fs["native_linux_bcmp_v1"],q/"ordinary-lib.so",result))
  old_obj=(d/"1"/"False"/(ROWS[1][0]+".o")).read_bytes();new_obj=(d/"2"/"False"/(ROWS[2][0]+".o")).read_bytes()
  assert elf_sections(old_obj)[".hia.abi"][1]==elf_sections(new_obj)[".hia.abi"][1]
  refs,creport,csha=build_c(d);assert csha==prior["original_function_extraction_sha256"]
  guard=d/"guard";run("cc","-O2","-pthread",P(__file__).parent/"fixtures/linux_bcmp_sequential4_joint_v1/guard.c","-ldl","-o",guard)
  digests=[]
  for fn,so,result in calls:
   proc=subprocess.run(["sh","-c",'ulimit -c 0;exec "$@"',"guard",str(guard),str(so)],capture_output=True,timeout=10,check=True);g=json.loads(proc.stdout);assert g=={"status":"PASS","calls":49,"faults":6,"stack":16384,"reserve":4096};result["guard"]=g
   stream=hashlib.sha256();count=alias=0
   def record(v):stream.update(struct.pack("<Q",v))
   for a in range(256):
    for b in range(256):record(check_bcmp(fn,refs,bytes([a]),bytes([b]),1));count+=1
   for n in (0,1,7,8,9,15,16,17,63,64,65,4095,4096,4097,65535,65536):
    a=b"z"*n;b=(b"z"*(n-1)+b"a") if n else b""
    for data in (a,b):record(check_bcmp(fn,refs,a,data,n));count+=1
   for size in (0,1,7,8,16,17,31,64,255):
    data=bytes((i*47+19)&255 for i in range(size));g=Guard(data,True)
    try:
     for shift in sorted({0,min(1,size),size//2,size}):
      n=size-shift;want=next(((x-y)&MASK for x,y in zip(data[:n],data[shift:]) if x!=y),0)
      assert fn(g.pointer,size,g.pointer+shift,n,n)==want and all(r["bcmp"](g.pointer,g.pointer+shift,n)&MASK==want for r in refs);record(want);alias+=1
    finally:g.close()
   g=Guard(b"",True)
   try:
    for n in (1,CAP,CAP+1,MASK):
     assert fn(g.base,0,g.base,n,n)==INVALID and fn(g.base,n,g.base,0,n)==INVALID
    assert fn(g.base,0,g.base,0,0)==0
   finally:g.close()
   assert count==prior["valid_rows_by_export"]["bcmp"] and alias==prior["bcmp_overlapping_read_rows"]
   result.update(valid_rows=count,alias_rows=alias,original_C_comparisons=3*(count+alias),invalid_no_access=8,zero_no_access=1,stream=stream.hexdigest());digests.append(stream.hexdigest())
  assert len(set(digests))==1
  report=dict(status="PASS_ORDINARY_BCMP_SMALL_GRAPH",prior_receipt_sha256=PRIOR,source_objects=ROWS,compiler_sha256=COMPILER_SHA,original_C_source_sha256=csha,original_C_profiles=creport,exact_provider_abi_sha256=sha(elf_sections(old_obj)[".hia.abi"][1]),results=results,scope="Existing ordinary anonymous supplied byte comparisons only; original bcmp caller and corpus unchanged. No kernel replacement, real system memory or production selection.",full_linux="HOLD")
  args.report.write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
if __name__=="__main__":main()
