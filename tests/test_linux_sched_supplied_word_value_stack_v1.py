#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Existing standalone anonymous integer provider actual guard and strict stack."""
import argparse,json,re,subprocess
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,MAX,ERR
from test_linux_sched_loadavg_decimal_values_v1_native import compile_hia
from test_linux_sched_supplied_crc64_stack_v1 import names_count
from linux_sched_supplied_xxh64_stack_decoder_v1 import analyze
from test_linux_sched_supplied_word_zero_masks_v1_native import model as word_model, IMP as WORD_IMP
from test_linux_sched_supplied_zero_bytemask_v1_native import model as zero_model,IMP as ZERO_IMP
from test_linux_sched_supplied_word_mask_projection64_v1_native import model as projection_model,mask,IMP as PROJ_IMP
from test_linux_sched_supplied_word_byte_count_mask_v1_native import model as count_model,IMP as COUNT_IMP
ROOT=Path(__file__).resolve().parents[1];HOST=ROOT/'tests/fixtures/linux_sched_supplied_word_value_stack_v1/guard.c'
SCAN='src/linux_bit_scan_v1.hepta';UA='src/linux_unaligned_fixed_v1.hepta'
GROUPS=[('word-zero-masks','word_zero_masks',WORD_IMP,[UA]),('zero-bytemask','zero_bytemask',ZERO_IMP,[SCAN,UA]),('word-mask-projection64','word_mask_projection64',PROJ_IMP,[SCAN,UA]),('word-byte-count-mask','word_byte_count_mask',COUNT_IMP,[UA])]
def row(x,m,n,v):
    if v is None:return x,m,n,ERR,[0]*5
    v=list(v)+[0]*(5-len(v));return x,m,n,0,v
def make_rows(group):
    rr=[]
    if group in (0,1,3):
        for mode in range(4):
            n=8 if mode&1 else 4;top=(1<<(8*n))-1
            if group==0:
                xs=[0,top]+[int.from_bytes(bytes(0 if i==j else (1 if i==j+1 else 0x55) for i in range(n)),'little') for j in range(n)]
                rr.extend(row(x,mode,40,word_model(x,mode)) for x in xs)
            if group==1:
                xs=[0,1,top]+[1<<(i*8+7) for i in range(n)]
                rr.extend(row(x,mode,8,None if mode&2 and x==0 else (zero_model(x,mode),)) for x in xs)
            if group==3:
                rr.extend(row(x,mode,8,(count_model(x,mode),)) for x in range(n))
                rr.extend(row(x,mode,8,None) for x in (n,n+1,MAX))
            if group in (0,1) and n==4:rr.append(row(1<<32,mode,40 if group==0 else 8,None))
        size=40 if group==0 else 8;rr.extend([row(1,5,size,None),row(1,0,size-1,None),row(1,0,size+1,None)])
    else:
        patterns=[1<<i for i in range(8)]+[0xff,0x55,0xaa,0x81,3,0xc0]
        rr.extend(row(mask(p),0,24,projection_model(mask(p))) for p in patterns)
        rr.extend(row(x,0,24,None) for x in (0,1,MAX));rr.extend([row(128,0,23,None),row(128,0,25,None)])
    return rr
def emit(b,rr):
    q=b/'rows.h';q.write_text('static const struct row rows[]={'+','.join('{'+','.join(str(x)+'ULL' for x in (a,m,n,rc))+',{'+','.join(str(x)+'ULL' for x in v)+'}}' for a,m,n,rc,v in rr)+'};\n');return q
def main():
    p=argparse.ArgumentParser()
    for n in ('compiler','source-bundle','build'):p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args();root=a.source_bundle.resolve();b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not list(b.iterdir());co=a.compiler.resolve();assert sha(co.read_bytes())==PIN
    results=[];prior={}
    for g,(slug,stem,imp,deps) in enumerate(GROUPS):
        base=b/str(g);base.mkdir();n='linux_sched_supplied_'+stem+'_v1';receipt=ROOT/f'validation/native-linux-sched-supplied-{slug}-v1-20261224/receipt.json';raw_receipt=receipt.read_bytes();r=json.loads(raw_receipt);prior[slug]=sha(raw_receipt)
        lock=json.loads((ROOT/f'compatibility/native-linux-sched-supplied-{slug}-v1-lock.json').read_text())
        s=(ROOT/'src'/(n+'.hepta')).read_bytes();assert sha(s)==r['source_sha256'];sources=[s];pairs=[[compile_hia(co,s,base,'caller-'+k,imp) for k in ('a','b')]];assert sha(pairs[0][0].read_bytes())==r['native_object_sha256']
        for path in deps:
            data=(root/path).read_bytes();d=lock['paths'][path];assert (len(data),sha(data),blob(data))==(d['bytes'],d['sha256'],d['blob'])
            provider=lock['providers'][path] if 'providers' in lock else lock['provider'];sources.append(data)
            pp=[compile_hia(co,data,base,Path(path).stem+'-'+k,{}) for k in ('a','b')];assert sha(pp[0].read_bytes())==provider['object_sha256'];pairs.append(pp)
        assert all(x.read_bytes()==y.read_bytes() for x,y in pairs)
        rr=make_rows(g);head=emit(base,rr);names,count=names_count(sources)
        for order in (0,1):
            pp=[row[order] for row in (pairs if order==0 else pairs[::-1])];so=base/f'native-{order}.so'
            run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,*pp]);assert b'There are no relocations' in run(['readelf','-Wr',so])
            try:static=analyze(so,count,names)
            except AssertionError as e:static={'status':'HOLD','reason':str(e)}
            exe=base/f'guard-{order}';run(['gcc','-O2','-pthread','-Wall','-Wextra','-I'+str(base),f'-DGROUP={g}',HOST,'-L'+str(base),'-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:'+so.name,'-o',exe]);assert re.search(rb'\bU native_'+n.encode()+rb'$',run(['nm','-D',exe]),re.M)
            proc=subprocess.run([str(exe)],capture_output=True,timeout=30)
            if proc.returncode:guard={'status':'ACTUAL_HOST_GUARD_HOLD','exit':proc.returncode,'stderr':proc.stderr.decode(errors='replace')}
            else:guard=json.loads(proc.stdout);assert guard=={'status':'PASS','stack_bytes':16384,'caller_reserve_bytes':4096,'actual_calls':len(rr),'stack_guard_faults':2}
            gate=static.get('entries',{}).get('native_'+n,{}).get('old_16KiB_engineering_bound_pass',False)
            results.append(dict(group=slug,order=order,old_engineering_gate_pass=gate,actual_guard=guard,static=static,model_rows_sha256=sha(head.read_bytes()),library_sha256=sha(so.read_bytes()),consumer_sha256=sha(exe.read_bytes())))
    rec=dict(status='PASS' if all(r['old_engineering_gate_pass'] and r['actual_guard']['status']=='PASS' for r in results) else 'HOLD',scope='standalone anonymous supplied integer mathematical providers only; no actual memory/text scan/address/state/device/security; no new original C corpus',prior_receipts=prior,results=results,guard_source_sha256=sha(HOST.read_bytes()),new_original_C_rows=0,live_kernel_calls=0,deployment=False)
    (b/'receipt.json').write_text(json.dumps(rec,indent=2,sort_keys=True)+'\n');print(json.dumps({'status':rec['status'],'groups':[(r['group'],r['order'],r['old_engineering_gate_pass'],r['actual_guard'],r['static'].get('entries',{}).get('native_linux_sched_supplied_'+r['group'].replace('-','_')+'_v1')) for r in results]},sort_keys=True))
if __name__=='__main__':main()
