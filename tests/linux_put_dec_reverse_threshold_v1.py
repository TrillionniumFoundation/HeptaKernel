#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Strict-first original full pure reverse-decimal scratch replay."""
from pathlib import Path
import argparse,contextlib,io,json,sys,tempfile
from linux_string_native_v1 import ROOT,COMPILER_SHA,sha,run,elf_sections
import linux_put_dec_reverse_values_native_v1 as prior
import linux_priority_arrays_stack_v1 as stack
S="a47e849670b83cf6e449c570c982fbe87dcdeacc3fe72ffc3ab51683051bd76e"
O="ff0c1ed94931b28fab6b8ed68b326335599824d1604dc4f8bb25002924737105"
BASE="c53cf0e4a34077a36e38fc22718dc4f104d566519407b8f9036c58853650ca9c"
def main():
 p=argparse.ArgumentParser()
 for n in ("compiler","qemu-i386","report"):p.add_argument("--"+n,type=Path,required=True)
 p.add_argument("--candidate",type=Path,default=ROOT/"src/linux_put_dec_reverse_threshold_v1.hepta")
 a=p.parse_args();raw=a.candidate.read_bytes();old=prior.SRC.read_bytes();assert sha(raw)==S and sha(old)==prior.S and sha(a.compiler.read_bytes())==COMPILER_SHA
 assert raw.split(b"block round(")[1]==old.split(b"block round(")[1]
 b=(ROOT/"validation/native-linux-put-dec-reverse-v1-20261224/report.json").read_bytes();assert sha(b)==BASE;old_report=json.loads(b)
 # Intervals partition the admitted inclusive range and exactly match decimal length.
 intervals=[(0,9,1)]+[(10**(n-1),10**n-1,n) for n in range(2,9)]
 assert intervals[0][0]==0 and intervals[-1][1]==99999999 and sum(hi-lo+1 for lo,hi,n in intervals)==100000000
 assert all(hi+1==intervals[i+1][0] for i,(_,hi,_) in enumerate(intervals[:-1]))
 def tree(v):
  return (1 if v<10 else 2) if v<100 else (3 if v<1000 else 4) if v<10000 else (5 if v<100000 else 6) if v<1000000 else (7 if v<10000000 else 8)
 assert all(tree(v)==n and len(str(v))==n for lo,hi,n in intervals for v in (lo,hi))
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp);real_native=prior.native;stack.NAMES={"native_linux_put_dec_reverse_values_v1"}
  objects=[real_native(a.compiler,x) for x in (old,raw)]
  assert [sha(x) for x in objects]==[prior.O,O] and elf_sections(objects[0])[".hia.abi"][1]==elf_sections(objects[1])[".hia.abi"][1]
  strict=[]
  def preflight(comp,source):
   obj=real_native(comp,source);q=d/sha(obj);q.mkdir(exist_ok=True);(q/"object.o").write_bytes(obj);so=prior.link(q,[q/"object.o"],"strict.so");s=stack.analyze(so,1);assert s["engineering_pass"]==1;strict.append(dict(source_sha256=sha(source),object_sha256=sha(obj),stack=s));return obj
  preflight(a.compiler,old)
  prior.native=preflight;prior.SRC=a.candidate;prior.S=S;prior.O=O
  out=d/"report.json";sys.argv=[sys.argv[0],"--compiler",str(a.compiler),"--qemu-i386",str(a.qemu_i386),"--report",str(out)]
  with contextlib.redirect_stdout(io.StringIO()):prior.main()
  got=json.loads(out.read_bytes())
  for k in ("profiles","native_rows","native_actual_calls","invalid_no_write","actual_original_C_calls","stream_sha256","original_excerpts_sha256","actual_guard","fixture_sha256","guard_source_sha256"):
   assert got[k]==old_report[k],k
  assert len(strict)==3
  report=dict(status="PASS_ORDINARY_DECIMAL_THRESHOLD",original_receipt_sha256=BASE,exact_write_suffix=True,intervals=intervals,proved_input_domain_count=100000000,strict_before_entry=strict,original_replay=got,scope="Same fixed anonymous 0..99,999,999 reverse decimal scratch. Only pre-write count selection changed; original check/write order and paired physical padding preserved. No system formatting, logs, device, kernel, or production selection.",full_linux="HOLD")
  a.report.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
if __name__=="__main__":main()
