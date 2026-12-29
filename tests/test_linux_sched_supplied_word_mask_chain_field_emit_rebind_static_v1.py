#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact existing ordinary typed consumer provider substitution, strict static only if HOLD."""
import argparse,json,os,tempfile
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN
from test_linux_sched_loadavg_decimal_values_v1_native import compile_hia
from test_linux_sched_supplied_word_mask_chain_v1_native import ROOT,N,WORD,ZERO,COUNT,SCAN,LOCK,IMP,WORD_IMP,ZERO_IMP,COUNT_IMP
from test_linux_sched_supplied_crc64_stack_v1 import names_count
from linux_sched_supplied_xxh64_stack_decoder_v1 import analyze
HIST=ROOT/'validation/native-linux-sched-supplied-word-mask-chain-stack-alt-v1-20261224/receipt.json'
ALT=ROOT/'validation/native-linux-sched-supplied-word-stack-alt-v1-20261224/receipt.json'
LEAF=ROOT/'validation/native-linux-sched-supplied-word-zero-masks-field-emit-v2-20261224/receipt.json'
def main():
 p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--source-bundle',type=Path,required=True);p.add_argument('--report',type=Path,required=True);a=p.parse_args()
 co=a.compiler.resolve();root=a.source_bundle.resolve();fs=os.statvfs(ROOT);assert fs.f_bavail*fs.f_frsize>=int(5.3*(1<<30)) and fs.f_favail>=70000;assert sha(co.read_bytes())==PIN
 hist=json.loads(HIST.read_bytes());leaf=json.loads(LEAF.read_bytes());alt=json.loads(ALT.read_bytes());lock=json.loads(LOCK.read_bytes())
 assert sha(HIST.read_bytes())=='dbb8d9020fd164dc0d169939411506c8ef5228df81dedbc803f631d793ea731f' and hist['status']=='HOLD' and leaf['status']=='PASS' and leaf['strict_first'] and alt['status']=='PASS'
 chain=(ROOT/'src'/(N.replace('_v1','_stack_alt_v1')+'.hepta')).read_bytes();assert sha(chain)==hist['alt_source_sha256'];chainimp={k:v for k,v in IMP.items() if k!='native_linux_get_unaligned_le64_v1'}
 sr={x['group']:x for x in alt['results']};data=[('chain',chain,chainimp,hist['alt_object_sha256'])]
 for path,slug,im in [(WORD,'word-zero-masks',WORD_IMP),(ZERO,'zero-bytemask',ZERO_IMP),(COUNT,'word-byte-count-mask',COUNT_IMP)]:
  x=(ROOT/path.replace('_v1.hepta','_stack_alt_v1.hepta')).read_bytes();assert sha(x)==sr[slug]['alt_source_sha256'];data.append((slug,x,{k:v for k,v in im.items() if k!='native_linux_put_unaligned_le64_v1'},hist['alt_provider_objects'][path]))
 scan=(root/SCAN).read_bytes();pin=lock['paths'][SCAN];assert (len(scan),sha(scan),blob(scan))==(pin['bytes'],pin['sha256'],pin['blob']);data.append(('scan',scan,{},hist['alt_provider_objects'][SCAN]))
 new=(ROOT/'src/linux_sched_supplied_word_zero_masks_field_emit_v2.hepta').read_bytes();assert sha(new)==leaf['new_source_sha256']
 data.append(('new-word-zero-masks',new,{},leaf['static']['new'][0]['object_sha256']))
 records={}
 with tempfile.TemporaryDirectory(dir='/tmp') as temp:
  d=Path(temp);pairs={}
  for name,src,imp,objpin in data:
   objs=[compile_hia(co,src,d,name+'-'+k,imp) for k in ('a','b')];assert objs[0].read_bytes()==objs[1].read_bytes() and sha(objs[0].read_bytes())==objpin;pairs[name]=(src,objs)
  for label,word in [('historic','word-zero-masks'),('substitute','new-word-zero-masks')]:
   keys=['chain',word,'zero-bytemask','word-byte-count-mask','scan'];names,count=names_count([pairs[k][0] for k in keys]);rows=[]
   for i in (0,1):
    order=keys if i==0 else keys[::-1];out=d/f'{label}-{i}.so';run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',out,*[pairs[k][1][i] for k in order]])
    assert not run(['nm','-u',out]).strip() and b'There are no relocations' in run(['readelf','-Wr',out])
    st=analyze(out,count,names);entry=st['entries']['native_'+N];assert not entry['old_16KiB_engineering_bound_pass']
    if label=='historic':assert entry==hist['guards'][i]['static']['entries']['native_'+N]
    rows.append(dict(order=order,static=st,linked_sha256=sha(out.read_bytes())))
   records[label]=rows
 rec=dict(status='HOLD',scope='existing exact ordinary anonymous numeric caller and one same-name leaf provider substitution; static only',existing_caller_source_sha256=sha(chain),caller_unchanged=True,provider_pins={k:{'source_sha256':sha(s),'object_sha256':v} for k,s,im,v in data},historical_receipt_sha256=sha(HIST.read_bytes()),leaf_receipt_sha256=sha(LEAF.read_bytes()),records=records,actual_candidate_calls=0,actual_new_C_calls=0,actual_guard_calls=0,cost_measured=False,deployment=False)
 a.report.write_text(json.dumps(rec,indent=2,sort_keys=True)+'\n');print(json.dumps({k:[x['static']['entries']['native_'+N] for x in v] for k,v in records.items()}))
if __name__=='__main__':main()
