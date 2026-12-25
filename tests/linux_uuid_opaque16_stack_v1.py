#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Actual ordinary opaque16 graph stack and conservative analysis outcomes."""
from linux_string_native_v1 import ROOT,COMPILER_SHA,sha
from linux_string_move_native_v1 import link
import linux_uuid_opaque16_values_native_v1 as val
import linux_priority_arrays_stack_v1 as stack
import argparse,json,re,tempfile,subprocess,shutil,os
from pathlib import Path
HOST=ROOT/'tests/fixtures/linux_uuid_opaque16_values_v1/guard.c';OLD=ROOT/'validation/native-linux-uuid-opaque16-values-v1-20261224/report.json'
def main():
 p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--report',type=Path,required=True);a=p.parse_args();assert sha(a.compiler.read_bytes())==COMPILER_SHA and shutil.disk_usage(ROOT).free>=int(5.3*(1<<30))+2097152 and os.statvfs(ROOT).f_favail>=70000
 assert sha(Path(stack.__file__).read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf'
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp);_,g=val.hbuild(a.compiler,d);assert json.loads(OLD.read_text())['graph']==g
  objs=[d/(r['module']+'.o') for r in g['modules']];stack.NAMES={s for r in g['modules'] for s in r['exports']}
  fncount=sum(len(re.findall(rb'^fn ',(ROOT/'src'/(r['module']+'.hepta')).read_bytes(),re.M)) for r in g['modules'])
  exe=d/'guard';stack.run('cc','-O2','-std=gnu11','-pthread',HOST,'-ldl','-o',exe)
  rows=[]
  for label,lib in [('forward',d/'ordinary-lib.so'),('reverse',link(d,objs[::-1],'reverse.so'))]:
   try:static=stack.analyze(lib,fncount)
   except (AssertionError,ValueError,IndexError,RuntimeError) as e:static={'status':'STATIC_ANALYSIS_HOLD','reason':str(e)}
   guards=[]
   for i in range(3):
    proc=subprocess.run(['sh','-c','ulimit -c 0;exec "$@"','guard',str(exe),str(lib),str(i)],capture_output=True,timeout=10)
    if proc.returncode:guards.append(dict(status='ACTUAL_GUARD_HOLD',case=i,returncode=proc.returncode,stderr_sha256=sha(proc.stderr)))
    else:
     q=json.loads(proc.stdout);assert q=={'status':'PASS','case':i,'actual_calls':3,'stack_bytes':16384,'reserve_bytes':4096,'guard_faults':2};guards.append(q)
   rows.append(dict(order=label,linked_sha256=sha(lib.read_bytes()),static=static,guards=guards))
  r=dict(status='ACTUAL_STACK_RESULTS',scope='Three ordinary anonymous opaque16 copied values, host guards only; exact old provider graph, no actual IDs or kernel',old_receipt_sha256=sha(OLD.read_bytes()),decoder_sha256=sha(Path(stack.__file__).read_bytes()),host_sha256=sha(HOST.read_bytes()),results=rows,actual_pass=sum(q.get('actual_calls',0) for t in rows for q in t['guards']),full_linux='HOLD')
  a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(r,sort_keys=True,indent=2)+'\n');print(r['actual_pass'],[q['static'].get('reason',q['static'].get('engineering_hold')) for q in rows])
if __name__=='__main__':main()
