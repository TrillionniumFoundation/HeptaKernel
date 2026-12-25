#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact anonymous opaque16 byte-loop same-ABI alternate, original strict stack gate."""
from linux_string_native_v1 import ROOT,COMPILER_SHA,sha
from linux_string_move_native_v1 import native
from linux_ordinary_graph_builder_v3 import build_graph
import linux_uuid_opaque16_values_native_v1 as old
import linux_priority_arrays_stack_v1 as stack
import argparse,json,re,tempfile,subprocess,shutil,os,sys
from pathlib import Path
SRC=ROOT/'src/linux_uuid_opaque16_stack_alt_v1.hepta';S='91bce6b461b2344107f308571a4ee80108a5210c9627276258585413067f6f77';O='d52aae48051f08cf78b9746301beba80b919fa106ed3632951714707ccb2b7b7'
OLD=ROOT/'validation/native-linux-uuid-opaque16-values-v1-20261224/report.json';STACK=ROOT/'validation/native-linux-uuid-opaque16-stack-v1-20261224/report.json';HOST=ROOT/'tests/fixtures/linux_uuid_opaque16_values_v1/guard.c'
def hbuild(comp,d,wrong=False):
 src=SRC.read_bytes();assert sha(src)==S
 needle=b'eq:bool = compare.eq(a_i,b_i)';assert src.count(needle)==1
 f,g=build_graph(comp,[dict(module=SRC.stem,source=src,source_sha256=S,object_sha256=O)],d,3,0,{SRC.stem:src.replace(needle,b'eq:bool = compare.ne(a_i,b_i)')} if wrong else None)
 return [f['native_linux_uuid_opaque16_'+name+'_v1'] for name in ('equal','copy','is_null')],g
def main():
 p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--report',type=Path,required=True);a=p.parse_args();assert sha(a.compiler.read_bytes())==COMPILER_SHA and shutil.disk_usage(ROOT).free>=int(5.3*(1<<30))+2097152 and os.statvfs(ROOT).f_favail>=70000
 before=json.loads(OLD.read_text());oldstack=json.loads(STACK.read_text());assert oldstack['actual_pass']==18
 assert sha(Path(stack.__file__).read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf'
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp);out=d/'semantic.json';old.hbuild=hbuild;old.S=S;old.O=O
  sys.argv=[str(Path(old.__file__)), '--compiler',str(a.compiler),'--report',str(out)];old.main();r=json.loads(out.read_text())
  for k in ('valid_rows','actual_native_calls','actual_original_C_calls','original_C_calls_by_inline','invalid_adapter_no_write_or_access','result_stream_sha256','original_exact_memcmp_memcpy_sha256'):assert r[k]==before[k]
  dd=d/'h';dd.mkdir();_,g=hbuild(a.compiler,dd);lib=dd/'ordinary-lib.so'
  stack.NAMES={'native_linux_uuid_opaque16_'+name+'_v1' for name in ('equal','copy','is_null')};static=stack.analyze(lib,len(re.findall(rb'^fn ',SRC.read_bytes(),re.M)))
  assert static['engineering_pass']==3 and {n:x['old_engineering_formula_bytes'] for n,x in static['entries'].items()}=={'native_linux_uuid_opaque16_equal_v1':7816,'native_linux_uuid_opaque16_copy_v1':7672,'native_linux_uuid_opaque16_is_null_v1':7288}
  exe=d/'guard';stack.run('cc','-std=gnu11','-O2','-pthread',HOST,'-ldl','-o',exe);guards=[]
  for i in range(3):
   proc=subprocess.run(['sh','-c','ulimit -c 0;exec "$@"','guard',str(exe),str(lib),str(i)],capture_output=True,timeout=10);assert proc.returncode==0,proc.stderr
   q=json.loads(proc.stdout);assert q=={'status':'PASS','case':i,'actual_calls':3,'stack_bytes':16384,'reserve_bytes':4096,'guard_faults':2};guards.append(q)
  oldobj=d/'old.o';oldobj.write_bytes(native(a.compiler,(ROOT/'src/linux_uuid_opaque16_values_v1.hepta').read_bytes()))
  bad=subprocess.run(['ld','-shared',str(oldobj),str(dd/(SRC.stem+'.o')),'-o',str(d/'bad.so')],capture_output=True)
  assert bad.returncode and b'multiple definition' in bad.stderr
  r.update(scope='Three exact ordinary anonymous fixed 16-byte copied value ABI alternatives using direct byte loops, no actual UUID identity or timing security guarantee, no random/parse/state/device/system or kernel. Old canonical memcpy/memcmp provider graph, conservative opcode rejection and actual guards remain unchanged.',old_semantic_receipt_sha256=sha(OLD.read_bytes()),old_stack_receipt_sha256=sha(STACK.read_bytes()),same_full_semantic_transcript=True,old_graph_actual_pass_preserved=18,new_actual_guard=guards,new_actual_guard_calls=9,static_stack=static,mutually_exclusive_duplicate_link_rejected=True,decoder_sha256=sha(Path(stack.__file__).read_bytes()),guard_sha256=sha(HOST.read_bytes()))
  a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(r,sort_keys=True,indent=2)+'\n');print('same full stream and 9 actual guard; original engineering 7816/7672/7288 pass')
if __name__=='__main__':main()
