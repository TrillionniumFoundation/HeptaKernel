#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Standalone same-ABI ordinary prefix structural alternate with old conservative gate."""
from linux_string_native_v1 import ROOT,COMPILER_SHA,sha
from linux_string_move_native_v1 import native
from linux_ordinary_graph_builder_v3 import build_graph
import linux_strprefix_values_native_v1 as old
import linux_priority_arrays_stack_v1 as stack
import argparse,json,re,tempfile,subprocess,shutil,os,sys
from pathlib import Path
SRC=ROOT/'src/linux_strprefix_stack_alt_v1.hepta';S='029e836f8211fd0985cb2612fa25bc7ab46b2255f6864989cfdd89976add9d66';O='e2103687eb42ece59f2fe4c57eceeaf0ea0d1253766bfc51200bf34e57463500'
OLD=ROOT/'validation/native-linux-strprefix-values-v1-20261224/report.json';STACK=ROOT/'validation/native-linux-strprefix-stack-v1-20261224/report.json';HOST=ROOT/'tests/fixtures/linux_strprefix_values_v1/guard.c'
def hbuild(comp,d,wrong=False):
 src=SRC.read_bytes();assert sha(src)==S
 needle=b'select(rb,one,len)';assert src.count(needle)==1
 f,g=build_graph(comp,[dict(module=SRC.stem,source=src,source_sha256=S,object_sha256=O)],d,2,0,{SRC.stem:src.replace(needle,b'select(rb,len,one)')} if wrong else None)
 return f['native_linux_str_has_prefix_v1'],f['native_linux_strstarts_v1'],g
def main():
 p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--linux',type=Path,required=True);p.add_argument('--report',type=Path,required=True);a=p.parse_args();assert sha(a.compiler.read_bytes())==COMPILER_SHA and shutil.disk_usage(ROOT).free>=int(5.3*(1<<30))+2097152 and os.statvfs(ROOT).f_favail>=70000
 before=json.loads(OLD.read_text());oldstack=json.loads(STACK.read_text());assert oldstack['actual_pass']==24
 assert sha(Path(stack.__file__).read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf'
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp);out=d/'semantic.json';old.hbuild=hbuild;old.S=S;old.O=O
  sys.argv=[str(Path(old.__file__)), '--compiler',str(a.compiler),'--linux',str(a.linux),'--report',str(out)];old.main();r=json.loads(out.read_text())
  for k in ('valid_rows','native_valid_calls','original_C_comparisons','native_invalid_view_rows','empty_prefix_rows','text_shorter_than_prefix_defined_early_rows','result_stream_sha256','original_C_string_bodies_sha256'):assert r[k]==before[k]
  dd=d/'h';dd.mkdir();_,_,g=hbuild(a.compiler,dd);lib=dd/'ordinary-lib.so'
  stack.NAMES={'native_linux_str_has_prefix_v1','native_linux_strstarts_v1'};static=stack.analyze(lib,len(re.findall(rb'^fn ',SRC.read_bytes(),re.M)))
  assert static['engineering_pass']==2 and all(x['old_engineering_formula_bytes']==11224 for x in static['entries'].values())
  exe=d/'guard';stack.run('cc','-std=gnu11','-O2','-pthread',HOST,'-ldl','-o',exe);guards=[]
  for i in range(6):
   proc=subprocess.run(['sh','-c','ulimit -c 0;exec "$@"','guard',str(exe),str(lib),str(i)],capture_output=True,timeout=10);assert proc.returncode==0,proc.stderr
   q=json.loads(proc.stdout);assert q=={'status':'PASS','case':i,'actual_calls':2,'stack_bytes':16384,'reserve_bytes':4096,'guard_faults':2};guards.append(q)
  oldobj=d/'old.o';oldobj.write_bytes(native(a.compiler,(ROOT/'src/linux_strprefix_values_v1.hepta').read_bytes()))
  bad=subprocess.run(['ld','-shared',str(oldobj),str(dd/(SRC.stem+'.o')),'-o',str(d/'bad.so')],capture_output=True)
  assert bad.returncode and b'multiple definition' in bad.stderr
  r.update(scope='Same ordinary literal prefix ABI, independent standalone full NUL prefix scan and immediate bounded byte compare. Old caller+typed early-stop providers remain exact and conservative HOLD retained; no real path/command/filter/state.',old_semantic_receipt_sha256=sha(OLD.read_bytes()),old_stack_receipt_sha256=sha(STACK.read_bytes()),same_full_semantic_transcript=True,old_graph_actual_pass_preserved=24,old_engineering_formula_bytes=34216,new_actual_guard=guards,new_actual_guard_calls=12,static_stack=static,mutually_exclusive_duplicate_link_rejected=True,decoder_sha256=sha(Path(stack.__file__).read_bytes()),guard_sha256=sha(HOST.read_bytes()))
  a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(r,sort_keys=True,indent=2)+'\n');print('same full semantic stream, 12 guard calls, both old engineering gate 11224 PASS')
if __name__=='__main__':main()
