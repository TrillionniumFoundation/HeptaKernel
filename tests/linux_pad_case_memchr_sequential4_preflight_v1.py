#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Strict-only negative preflight of an existing five-object ordinary graph."""
import argparse,pathlib,tempfile,re,json
from linux_string_native_v1 import ROOT,sha,COMPILER_SHA
from linux_ordinary_graph_builder_v3 import build_graph
import linux_priority_arrays_stack_v1 as stack
import linux_string_pad_case_native_v1 as pad
P=pathlib.Path
def main():
 ap=argparse.ArgumentParser();ap.add_argument("--compiler",type=P,required=True);ap.add_argument("--candidate",type=P,default=ROOT/"src/linux_memchr_sequential4_v1.hepta");ap.add_argument("--report",type=P,required=True);a=ap.parse_args();assert sha(a.compiler.read_bytes())==COMPILER_SHA
 raw=(ROOT/"validation/native-linux-string-helpers-v1-20261224/report-pad-case.json").read_bytes();prior=json.loads(raw)
 paths=[pad.SOURCE,pad.COPY,pad.LENGTH,pad.ctype.SOURCE,pad.READS]
 ss=[prior["source_sha256"]]+prior["provider_source_sha256"];oo=[prior["build"]["caller_object_sha256"]]+prior["build"]["provider_object_sha256"]
 def row(p,s,o):
  b=p.read_bytes();assert sha(b)==s;return dict(module=p.stem,source=b,source_sha256=s,object_sha256=o)
 r0=[row(p,s,o) for p,s,o in zip(paths,ss,oo)]
 r1=r0[:-1]+[row(a.candidate,"d9fae70df97e62a70214559dc0ed444cef8b3a7602cf88e6c2b39b9c7ee6b5d1","c768586010901d7a011eb44bb5ee2b6d9718ff4255bc578880a806dff0b2d819")]
 stack.NAMES={n for r in r0 for n in re.search(rb'^exports\((.*?)\)',r["source"],re.M)[1].decode().split(",")}
 records=[]
 with tempfile.TemporaryDirectory() as tmp:
  for name,rows in [("old",r0),("new",r1)]:
   for rev in (False,True):
    q=P(tmp)/name/str(rev);q.mkdir(parents=True)
    _,g=build_graph(a.compiler,rows[::-1] if rev else rows,q,len(stack.NAMES),6)
    try:
     stack.analyze(q/"ordinary-lib.so",sum(len(re.findall(rb'^fn ',r["source"],re.M)) for r in rows))
    except AssertionError as e:
     assert e.args==(("unknown opcode",["cld","jae","jbe","rep"]),),e.args
     records.append(dict(provider=name,order="reverse" if rev else "forward",graph=g,status="HOLD_STRICT_DECODER_REFUSAL",error=e.args[0],candidate_entry_calls=0))
    else:raise AssertionError("Prior refusal changed; do not continue automatically")
 report=dict(status="HOLD_STRICT_DECODER_REFUSAL",compiler_sha256=COMPILER_SHA,prior_receipt_sha256=sha(raw),results=records,scope="Existing original anonymous copied-byte pad/case five-object graph, same caller and other providers, exact prior and sequential-four candidates. Strict refusal in both orders stops all entry invocation. No decoder relaxation or new graph; no actual kernel, system or production.")
 a.report.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
if __name__=="__main__":main()
