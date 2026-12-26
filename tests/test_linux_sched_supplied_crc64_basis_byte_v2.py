#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Same ABI anonymous CRC value alternate: linear byte basis, unchanged gate."""
import argparse,ctypes as C,json,re,struct,subprocess,statistics,sys,time,os
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,MAX,ERR
from test_linux_sched_supplied_crc64_values_v1_native import ROOT,N,LOCK,BE,UA,IMP,B_TABLE,R_TABLE,cases,data,model,ccode,native,call
from test_linux_sched_supplied_crc64_stack_v1 import HOST,PRIOR,ENTRIES,names_count,check_guard
from test_linux_sched_loadavg_decimal_values_v1_native import compile_hia
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import linked
from linux_sched_supplied_xxh64_stack_decoder_v1 import analyze
ALT=ROOT/'src/linux_sched_supplied_crc64_basis_byte_v2.hepta'
STRICT=ROOT/'src/linux_sched_supplied_crc64_stack_alt_v1.hepta'
STRICT_RECEIPT=ROOT/'validation/native-linux-sched-supplied-crc64-stack-alt-v1-20261224/receipt.json'
OLDSTACK=ROOT/'validation/native-linux-sched-supplied-crc64-stack-v1-20261224/receipt.json'
ALT_IMP={}
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--qemu-i386',type=Path,required=True);p.add_argument('--source-bundle',type=Path,required=True);p.add_argument('--build',type=Path,required=True);a=p.parse_args()
    root=a.source_bundle.resolve();b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not list(b.iterdir());co=a.compiler.resolve();q=a.qemu_i386.resolve();lock=json.loads(LOCK.read_text());assert sha(co.read_bytes())==PIN and sha(q.read_bytes())==lock['qemu_i386_sha256']
    prior=PRIOR.read_bytes();old_stack=OLDSTACK.read_bytes();assert sha(prior)=='9b118d71341ef2dbc5215b23dc659567eeb392d372996978851306ab656f0556' and sha(old_stack)=='1234bba142cfa2b7c63238afcf8784a354072a8a82939ea7e8ecd48c8c1a68d7'
    r=json.loads(prior);st=json.loads(old_stack)
    for n,d in lock['paths'].items():
        x=(root/n).read_bytes();assert (len(x),sha(x),blob(x))==(d['bytes'],d['sha256'],d['blob'])
    old=(ROOT/'src'/(N+'.hepta')).read_bytes();alt=ALT.read_bytes();be=(root/BE).read_bytes();ua=(root/UA).read_bytes()
    assert sha(old)==r['source_sha256']
    strict=STRICT.read_bytes();sr=json.loads(STRICT_RECEIPT.read_bytes());assert sha(STRICT_RECEIPT.read_bytes())=='40a610cece5a4adedaf0296a324fd54d6d3aece0be10fd8863b8d408dfb909e8' and sha(strict)==sr['source_sha256'] and sr['old_engineering_gate_pass'];raw=[(old,'old',IMP),(alt,'alt',ALT_IMP),(be,'be',{}),(ua,'unaligned',{}),(strict,'strict',{'native_linux_crc64_be_byte_value_v1':1})]
    pairs=[[compile_hia(co,x,b,tag+'-'+k,i) for k in ('a','b')] for x,tag,i in raw]
    assert all(x.read_bytes()==y.read_bytes() for x,y in pairs) and [sha(pairs[i][0].read_bytes()) for i in (0,2,3)]==[r['native_object_sha256'],r['providers'][BE],r['providers'][UA]]
    assert sha(pairs[4][0].read_bytes())==sr['native_object_sha256'];libs=[linked([pairs[0][0],pairs[2][0],pairs[3][0]],b,'old'),linked([pairs[4][0],pairs[2][0]],b,'strict'),linked([pairs[1][0]],b,'alt-0'),linked([pairs[1][1]],b,'alt-1')]

    # Gate replay before any actual native entry invocation.
    # linked() only produces/loads pure ELF via ctypes; do not use its exports.
    names,count=names_count([alt]);results=[]
    for k in (0,1):
        so=b/f'alt-{k}.so';assert not run(['nm','-u',so]).strip() and b'There are no relocations' in run(['readelf','-Wr',so])
        static=analyze(so,count,names)
        results.append(dict(order=k,static=static,library_sha256=sha(so.read_bytes())))
    gate=all(x['static']['entries'][n]['old_16KiB_engineering_bound_pass'] for x in results for n in ENTRIES)
    assert not gate, "This frozen candidate was HOLD; do not use this replay for a different candidate"
    rec=dict(status='HOLD',scope='static-only replay; frozen anonymous ordinary CRC64 basis candidate; no actual candidate execution',native_object_sha256=sha(pairs[1][0].read_bytes()),source_sha256=sha(alt),prior_strict_receipt_sha256=sha(STRICT_RECEIPT.read_bytes()),results=results,old_engineering_gate_pass=False,actual_candidate_calls=0)
    (b/'static-hold-replay.json').write_text(json.dumps(rec,indent=2,sort_keys=True)+'\n');print(json.dumps({'status':rec['status'],'entries':[{n:x['static']['entries'][n] for n in sorted(ENTRIES)} for x in results]}))

if __name__=='__main__':main()
