#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Static-only frozen ordinary anonymous numeric cross-width pair candidate."""
import argparse,json,os,tempfile
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,run,PIN
from test_linux_sched_loadavg_decimal_values_v1_native import compile_hia
from test_linux_sched_supplied_crc64_stack_v1 import names_count
from linux_sched_supplied_xxh64_stack_decoder_v1 import analyze
from test_linux_sched_supplied_word_width_projection_v1_native import ROOT,N
PRIOR=ROOT/'validation/native-linux-sched-supplied-word-width-projection-stack-alt-v1-20261224/receipt.json'
OLD=ROOT/'src/linux_sched_supplied_word_width_projection_stack_alt_v1.hepta'
NEW=ROOT/'src/linux_sched_supplied_word_width_projection_pair_v2.hepta'
def main():
 p=argparse.ArgumentParser();p.add_argument('--compiler',required=True,type=Path);p.add_argument('--report',required=True,type=Path);a=p.parse_args()
 co=a.compiler.resolve();fs=os.statvfs(ROOT);assert fs.f_bavail*fs.f_frsize>=int(5.3*(1<<30)) and fs.f_favail>=70000;assert sha(co.read_bytes())==PIN
 prior=json.loads(PRIOR.read_bytes());old=OLD.read_bytes();new=NEW.read_bytes();assert prior['status']=='PASS' and sha(old)==prior['alt_source_sha256']
 # Widening and all serialized read/write helpers unchanged.
 assert old.split(b'block narrow_loop(',1)[0].replace(b'narrow_loop(mi,mo,m32,mask32,zero_m)',b'narrow_loop(mi,mo,m32,mask32,zero_m,zero_m)')==new.split(b'block narrow_loop(',1)[0]
 assert old[old.index(b'block done()'):]==new[new.index(b'block done()'):]
 results={}
 with tempfile.TemporaryDirectory(dir='/tmp') as t:
  b=Path(t)
  for label,src in [('old',old),('new',new)]:
   objs=[compile_hia(co,src,b,label+'-'+k,{}) for k in ('a','b')];assert objs[0].read_bytes()==objs[1].read_bytes()
   if label=='old':assert sha(objs[0].read_bytes())==prior['alt_object_sha256']
   names,count=names_count([src]);records=[]
   for k,o in enumerate(objs):
    so=b/f'{label}-{k}.so';run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,o]);assert not run(['nm','-u',so]).strip() and b'There are no relocations' in run(['readelf','-Wr',so])
    st=analyze(so,count,names);e=st['entries']['native_'+N];assert e['old_16KiB_engineering_bound_pass']==(label=='old');records.append(dict(object_sha256=sha(o.read_bytes()),library_sha256=sha(so.read_bytes()),static=st))
   results[label]=records
 report=dict(status='HOLD',scope='anonymous supplied numeric width projection pair arithmetic only; strict static-only; no actual input reads, writes, kernel/system',prior_receipt_sha256=sha(PRIOR.read_bytes()),source_pins={'old':sha(old),'new':sha(new)},strict_first=True,results=results,actual_candidate_calls=0,actual_new_C_calls=0,actual_guard_calls=0,cost_measured=False,deployment=False)
 a.report.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(json.dumps({k:[x['static']['entries']['native_'+N] for x in v] for k,v in results.items()}))
if __name__=='__main__':main()
